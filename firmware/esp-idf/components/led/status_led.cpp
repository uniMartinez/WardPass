#include "vault/led/status_led.hpp"
#include "vault/led/backup_pattern.hpp"
#include "vault/led/session_pattern.hpp"

#include "driver/gpio.h"
#include "freertos/task.h"

#include "vault/board/pins.hpp"

namespace vault::led {
namespace {

void write_rgb(const bool red, const bool green, const bool blue) {
    // En el LED de ánodo común cada canal se enciende llevando su cátodo a
    // nivel bajo. Cada cátodo requiere su propia resistencia en el hardware.
    gpio_set_level(vault::board::kLedRed, red ? 0 : 1);
    gpio_set_level(vault::board::kLedGreen, green ? 0 : 1);
    gpio_set_level(vault::board::kLedBlue, blue ? 0 : 1);
}

}  // namespace

esp_err_t StatusLed::initialize() {
    if (timer_ != nullptr) return ESP_ERR_INVALID_STATE;
    // Precarga el nivel apagado antes de habilitar las salidas para evitar un
    // destello causado por el nivel bajo inicial del registro de salida.
    write_rgb(false, false, false);

    gpio_config_t config{};
    config.pin_bit_mask = (1ULL << vault::board::kLedRed) |
                          (1ULL << vault::board::kLedGreen) |
                          (1ULL << vault::board::kLedBlue);
    config.mode = GPIO_MODE_OUTPUT;
    config.pull_up_en = GPIO_PULLUP_DISABLE;
    config.pull_down_en = GPIO_PULLDOWN_DISABLE;
    config.intr_type = GPIO_INTR_DISABLE;
    esp_err_t result = gpio_config(&config);
    if (result == ESP_OK) {
        set(Status::Off);
        esp_timer_create_args_t args{};
        args.callback = timer_callback;
        args.arg = this;
        args.name = "status_led";
        result = esp_timer_create(&args, &timer_);
        if (result == ESP_OK) result = esp_timer_start_periodic(timer_, 50'000);
        if (result != ESP_OK && timer_ != nullptr) {
            esp_timer_delete(timer_);
            timer_ = nullptr;
        }
    }
    return result;
}

void StatusLed::set(const Status status) {
    portENTER_CRITICAL(&mutex_);
    if (status != status_) pattern_start_us_ = esp_timer_get_time();
    status_ = status;
    render_locked();
    portEXIT_CRITICAL(&mutex_);
}

StatusLed::~StatusLed() {
    if (timer_ != nullptr) {
        esp_timer_stop(timer_);
        esp_timer_delete(timer_);
    }
}

void StatusLed::set_backup_pending(const bool pending) {
    portENTER_CRITICAL(&mutex_);
    if (pending != backup_pending_) pattern_start_us_ = esp_timer_get_time();
    backup_pending_ = pending;
    render_locked();
    portEXIT_CRITICAL(&mutex_);
}

void StatusLed::set_session_activity(const TickType_t last_activity,
                                      const TickType_t timeout) {
    portENTER_CRITICAL(&mutex_);
    last_activity_ = last_activity;
    session_timeout_ = timeout;
    // Do not restart the independent five-second backup pattern.
    render_locked();
    portEXIT_CRITICAL(&mutex_);
}

void StatusLed::timer_callback(void* context) {
    auto& self = *static_cast<StatusLed*>(context);
    portENTER_CRITICAL(&self.mutex_);
    self.render_locked();
    portEXIT_CRITICAL(&self.mutex_);
}

void StatusLed::render_locked() {
    switch (status_) {
        case Status::Off:
            write_rgb(false, false, false);
            break;
        case Status::Locked:
        case Status::Error:
            write_rgb(true, false, false);
            break;
        case Status::Authenticating:
            write_rgb(false, false, true);
            break;
        case Status::SessionActive: {
            const bool yellow = backup_pending_ && backup_pulse_yellow(
                static_cast<std::uint64_t>(esp_timer_get_time() - pattern_start_us_));
            const auto elapsed = static_cast<TickType_t>(xTaskGetTickCount() - last_activity_);
            const bool green = session_timeout_ == 0 ||
                               session_green_on(elapsed, session_timeout_);
            // Compose complete RGB: yellow overrides a countdown off interval,
            // rather than showing red by disabling just the green channel.
            write_rgb(yellow, yellow || green, false);
            break;
        }
    }
}

Status StatusLed::status() const {
    portENTER_CRITICAL(&mutex_);
    const auto current = status_;
    portEXIT_CRITICAL(&mutex_);
    return current;
}

}  // namespace vault::led
