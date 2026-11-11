#include "vault/input/encoder_input.hpp"

#include <cstdint>

#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "vault/board/pins.hpp"
#include "vault/domain/event.hpp"

namespace vault::input {
namespace {
constexpr std::uint32_t kButtonDebounceMs = 35;
constexpr std::uint32_t kLongPressMs = 700;
constexpr std::uint32_t kDoubleClickMs = 300;
constexpr std::int8_t kQuadratureTransitionsPerDetent = 2;

// Tabla de transición Gray para un encoder mecánico. Los valores inválidos o
// los rebotes que regresan al estado anterior suman cero.
constexpr std::int8_t kQuadratureTable[16]{
    0, -1, 1, 0,
    1, 0, 0, -1,
    -1, 0, 0, 1,
    0, 1, -1, 0,
};
}

EncoderInput::EncoderInput(vault::app::EventQueue& event_queue)
    : event_queue_(event_queue),
      button_gesture_(pdMS_TO_TICKS(kLongPressMs)) {}

EncoderInput::~EncoderInput() {
    if (single_click_timer_ != nullptr) {
        xTimerDelete(single_click_timer_, 0);
    }
}

esp_err_t EncoderInput::initialize() {
    if (single_click_timer_ != nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    single_click_timer_ = xTimerCreate("encoder_1x",
                                      pdMS_TO_TICKS(kDoubleClickMs),
                                      pdFALSE,
                                      this,
                                      single_click_timer_callback);
    if (single_click_timer_ == nullptr) {
        return ESP_ERR_NO_MEM;
    }

    gpio_config_t rotary_config{};
    rotary_config.pin_bit_mask = (1ULL << vault::board::kEncoderA) |
                                 (1ULL << vault::board::kEncoderB);
    rotary_config.mode = GPIO_MODE_INPUT;
    rotary_config.pull_up_en = GPIO_PULLUP_ENABLE;
    rotary_config.pull_down_en = GPIO_PULLDOWN_DISABLE;
    rotary_config.intr_type = GPIO_INTR_ANYEDGE;
    esp_err_t result = gpio_config(&rotary_config);
    if (result != ESP_OK) {
        return result;
    }

    gpio_config_t button_config{};
    button_config.pin_bit_mask = (1ULL << vault::board::kEncoderButton);
    button_config.mode = GPIO_MODE_INPUT;
    button_config.pull_up_en = GPIO_PULLUP_ENABLE;
    button_config.pull_down_en = GPIO_PULLDOWN_DISABLE;
    button_config.intr_type = GPIO_INTR_ANYEDGE;
    result = gpio_config(&button_config);
    if (result != ESP_OK) {
        return result;
    }

    result = gpio_install_isr_service(0);
    if (result != ESP_OK && result != ESP_ERR_INVALID_STATE) {
        return result;
    }

    quadrature_state_ = static_cast<std::uint8_t>(
        (gpio_get_level(vault::board::kEncoderA) << 1) |
        gpio_get_level(vault::board::kEncoderB));

    result = gpio_isr_handler_add(vault::board::kEncoderA, rotary_isr, this);
    if (result != ESP_OK) {
        return result;
    }
    result = gpio_isr_handler_add(vault::board::kEncoderB, rotary_isr, this);
    if (result != ESP_OK) {
        return result;
    }
    return gpio_isr_handler_add(vault::board::kEncoderButton, button_isr, this);
}

void EncoderInput::rotary_isr(void* argument) {
    auto* input = static_cast<EncoderInput*>(argument);
    if (input == nullptr) {
        return;
    }

    const std::uint8_t current = static_cast<std::uint8_t>(
        (gpio_get_level(vault::board::kEncoderA) << 1) |
        gpio_get_level(vault::board::kEncoderB));
    const std::uint8_t transition = static_cast<std::uint8_t>(
        (input->quadrature_state_ << 2) | current);
    input->quadrature_state_ = current;
    input->quadrature_accumulator_ += kQuadratureTable[transition & 0x0F];

    // El encoder de esta variante produce dos transiciones válidas por detente.
    // Publicar solo al completarlas evita avances parciales durante el rebote.
    if (input->quadrature_accumulator_ >= kQuadratureTransitionsPerDetent) {
        input->quadrature_accumulator_ = 0;
        static_cast<void>(input->event_queue_.post_from_isr(
            vault::domain::Event::RotateClockwise));
    } else if (input->quadrature_accumulator_ <= -kQuadratureTransitionsPerDetent) {
        input->quadrature_accumulator_ = 0;
        static_cast<void>(input->event_queue_.post_from_isr(
            vault::domain::Event::RotateCounterClockwise));
    }
}

void EncoderInput::button_isr(void* argument) {
    auto* input = static_cast<EncoderInput*>(argument);
    if (input == nullptr) {
        return;
    }
    const std::uint32_t now = xTaskGetTickCountFromISR();
    const std::uint32_t debounce_ticks = pdMS_TO_TICKS(kButtonDebounceMs);
    if ((now - input->last_button_tick_) < debounce_ticks) {
        return;
    }
    input->last_button_tick_ = now;

    if (gpio_get_level(vault::board::kEncoderButton) == 0) {
        portENTER_CRITICAL_ISR(&input->button_mux_);
        input->button_gesture_.press(now);
        portEXIT_CRITICAL_ISR(&input->button_mux_);
        return;
    }

    portENTER_CRITICAL_ISR(&input->button_mux_);
    const ButtonGestureResult result = input->button_gesture_.release(now);
    const bool click_pending = input->button_gesture_.single_click_pending();
    portEXIT_CRITICAL_ISR(&input->button_mux_);

    BaseType_t timer_task_woken = pdFALSE;
    if (result == ButtonGestureResult::None && click_pending) {
        if (xTimerResetFromISR(input->single_click_timer_, &timer_task_woken) != pdPASS) {
            portENTER_CRITICAL_ISR(&input->button_mux_);
            const ButtonGestureResult fallback = input->button_gesture_.timeout();
            portEXIT_CRITICAL_ISR(&input->button_mux_);
            if (fallback == ButtonGestureResult::Select) {
                static_cast<void>(input->event_queue_.post_from_isr(
                    vault::domain::Event::Select));
            }
        }
    } else if (result == ButtonGestureResult::DoubleSelect) {
        static_cast<void>(
            xTimerStopFromISR(input->single_click_timer_, &timer_task_woken));
        static_cast<void>(input->event_queue_.post_from_isr(
            vault::domain::Event::DoubleSelect));
    } else if (result == ButtonGestureResult::LongSelect) {
        static_cast<void>(input->event_queue_.post_from_isr(
            vault::domain::Event::LongSelect));
    }
    if (timer_task_woken == pdTRUE) {
        portYIELD_FROM_ISR();
    }
}

void EncoderInput::single_click_timer_callback(const TimerHandle_t timer) {
    auto* input = static_cast<EncoderInput*>(pvTimerGetTimerID(timer));
    if (input == nullptr) return;

    portENTER_CRITICAL(&input->button_mux_);
    const ButtonGestureResult result = input->button_gesture_.timeout();
    portEXIT_CRITICAL(&input->button_mux_);
    if (result == ButtonGestureResult::Select) {
        static_cast<void>(input->event_queue_.post(vault::domain::Event::Select));
    }
}

}  // namespace vault::input
