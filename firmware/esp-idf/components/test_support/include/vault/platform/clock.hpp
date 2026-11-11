/**
 * @file clock.hpp
 * @brief Reloj monotono sustituible para pruebas deterministas.
 * @ingroup test_support
 */
#pragma once

#include <cstdint>

namespace vault::platform {

/** @brief Fuente abstracta de tiempo monotono en microsegundos. */
class Clock {
public:
    virtual ~Clock() = default;
    [[nodiscard]] virtual std::int64_t now_us() const = 0;
};

/** @return Reloj monotono respaldado por la plataforma ESP-IDF. */
[[nodiscard]] Clock& system_clock();

/** @brief Reloj controlable utilizado por pruebas deterministas. */
class ManualClock final : public Clock {
public:
    explicit ManualClock(const std::int64_t initial_us = 0)
        : current_us_(initial_us) {}

    [[nodiscard]] std::int64_t now_us() const override {
        return current_us_;
    }

    void set_us(const std::int64_t value) {
        current_us_ = value;
    }

    void advance_us(const std::int64_t delta) {
        current_us_ += delta;
    }

private:
    std::int64_t current_us_;
};

}  // namespace vault::platform
