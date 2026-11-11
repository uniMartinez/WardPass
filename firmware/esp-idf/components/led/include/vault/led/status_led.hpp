/**
 * @file status_led.hpp
 * @brief Indicador RGB de estado operativo del producto.
 * @ingroup hardware
 */
#pragma once

#include <cstdint>

#include "esp_err.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"

namespace vault::led {

/** @brief Estados visuales representables por el LED RGB. */
enum class Status : std::uint8_t {
    Off,
    Locked,
    Authenticating,
    SessionActive,
    Error,
};

/** @brief Controla el LED RGB y conserva el ultimo estado solicitado. */
class StatusLed final {
public:
    StatusLed() = default;
    StatusLed(const StatusLed&) = delete;
    StatusLed& operator=(const StatusLed&) = delete;
    ~StatusLed();
    [[nodiscard]] esp_err_t initialize();
    void set(Status status);
    /** The reminder decorates SessionActive only; other states retain priority. */
    void set_backup_pending(bool pending);
    /** Receives the controller's existing inactivity reference and timeout.
     * A zero timeout disables this visual overlay. No session state is changed.
     */
    void set_session_activity(TickType_t last_activity, TickType_t timeout);
    [[nodiscard]] Status status() const;

private:
    static void timer_callback(void* context);
    void render_locked();
    mutable portMUX_TYPE mutex_ = portMUX_INITIALIZER_UNLOCKED;
    esp_timer_handle_t timer_{nullptr};
    Status status_{Status::Off};
    bool backup_pending_{false};
    std::int64_t pattern_start_us_{0};
    TickType_t last_activity_{0};
    TickType_t session_timeout_{0};
};

}  // namespace vault::led
