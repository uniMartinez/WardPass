/**
 * @file encoder_input.hpp
 * @brief Adaptador GPIO/FreeRTOS del encoder rotatorio y su pulsador.
 * @ingroup hardware
 */
#pragma once

#include <cstdint>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/timers.h"

#include "vault/app/event_queue.hpp"
#include "vault/input/button_gesture.hpp"

namespace vault::input {

/**
 * @brief Convierte interrupciones del encoder en eventos de dominio.
 *
 * Acumula la cuadratura y delega la clasificacion temporal del pulsador a
 * ButtonGesture. Los eventos se publican mediante EventQueue.
 */
class EncoderInput final {
public:
    explicit EncoderInput(vault::app::EventQueue& event_queue);
    ~EncoderInput();

    EncoderInput(const EncoderInput&) = delete;
    EncoderInput& operator=(const EncoderInput&) = delete;

    /** @return `ESP_OK` si GPIO, ISR y temporizador quedan configurados. */
    [[nodiscard]] esp_err_t initialize();

private:
    static void rotary_isr(void* argument);
    static void button_isr(void* argument);
    static void single_click_timer_callback(TimerHandle_t timer);

    vault::app::EventQueue& event_queue_;
    volatile std::uint8_t quadrature_state_{0};
    volatile std::int8_t quadrature_accumulator_{0};
    volatile std::uint32_t last_button_tick_{0};
    ButtonGesture button_gesture_;
    TimerHandle_t single_click_timer_{nullptr};
    portMUX_TYPE button_mux_ = portMUX_INITIALIZER_UNLOCKED;
};

}  // namespace vault::input
