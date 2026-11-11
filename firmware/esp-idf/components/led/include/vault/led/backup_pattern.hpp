#pragma once
#include <cstdint>

namespace vault::led {
/** Two 200 ms yellow pulses, separated by 200 ms green, every 5 seconds. */
constexpr bool backup_pulse_yellow(const std::uint64_t elapsed_us) {
    const auto phase = elapsed_us % 5'000'000;
    return phase < 200'000 || (phase >= 400'000 && phase < 600'000);
}
}  // namespace vault::led
