#pragma once

#include <cstdint>
#include "freertos/FreeRTOS.h"

namespace vault::led {

/** Green countdown from the same ticks used by ProductController.
 * More than 30 s: steady. Last 30 s: 1800 ms on / 200 ms off.
 * Last 10 s: 300 ms on / 200 ms off. At expiry, green stays off until
 * the controller changes the actual state; the LED never closes a session.
 */
constexpr bool session_green_on(const TickType_t elapsed,
                                const TickType_t timeout) {
    if (elapsed >= timeout) return false;
    const auto remaining_ms =
        (std::uint64_t{timeout - elapsed} * 1000) / configTICK_RATE_HZ;
    if (remaining_ms > 30'000) return true;
    const std::uint64_t period_ms = remaining_ms > 10'000 ? 2'000 : 500;
    const auto elapsed_ms = (std::uint64_t{elapsed} * 1000) / configTICK_RATE_HZ;
    return elapsed_ms % period_ms < period_ms - 200;
}

}  // namespace vault::led
