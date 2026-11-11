/**
 * @file button_gesture.hpp
 * @brief Clasificacion temporal de pulsacion simple, doble y larga.
 * @ingroup hardware
 */
#pragma once

#include <cstdint>

namespace vault::input {

/** @brief Gesto reconocido al soltar el boton o vencer el temporizador. */
enum class ButtonGestureResult : std::uint8_t {
    None,
    Select,
    DoubleSelect,
    LongSelect,
};

/**
 * @brief Clasifica pulsaciones sin depender de GPIO ni de FreeRTOS.
 *
 * El llamador programa una espera cuando single_click_pending() es verdadero y
 * llama timeout() al vencer. Asi se distingue una pulsacion simple de una doble.
 */
class ButtonGesture final {
public:
    explicit ButtonGesture(std::uint32_t long_press_ticks);

    void press(std::uint32_t tick);
    [[nodiscard]] ButtonGestureResult release(std::uint32_t tick);
    [[nodiscard]] ButtonGestureResult timeout();
    [[nodiscard]] bool single_click_pending() const;

private:
    std::uint32_t long_press_ticks_;
    std::uint32_t press_tick_{0};
    bool pressed_{false};
    bool single_click_pending_{false};
};

}  // namespace vault::input
