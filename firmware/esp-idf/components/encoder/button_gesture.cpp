#include "vault/input/button_gesture.hpp"

namespace vault::input {

ButtonGesture::ButtonGesture(const std::uint32_t long_press_ticks)
    : long_press_ticks_(long_press_ticks) {}

void ButtonGesture::press(const std::uint32_t tick) {
    press_tick_ = tick;
    pressed_ = true;
}

ButtonGestureResult ButtonGesture::release(const std::uint32_t tick) {
    if (!pressed_) return ButtonGestureResult::None;
    pressed_ = false;

    if ((tick - press_tick_) >= long_press_ticks_) {
        return ButtonGestureResult::LongSelect;
    }
    if (single_click_pending_) {
        single_click_pending_ = false;
        return ButtonGestureResult::DoubleSelect;
    }
    single_click_pending_ = true;
    return ButtonGestureResult::None;
}

ButtonGestureResult ButtonGesture::timeout() {
    if (!single_click_pending_) return ButtonGestureResult::None;
    single_click_pending_ = false;
    return ButtonGestureResult::Select;
}

bool ButtonGesture::single_click_pending() const {
    return single_click_pending_;
}

}  // namespace vault::input
