/**
 * @file state_machine.cpp
 * @brief Implementacion de las transiciones puras de la aplicacion.
 * @details No accede a hardware ni persistencia; devuelve acciones para que el
 * controlador ejecute los efectos externos.
 */
#include "vault/app/state_machine.hpp"

namespace vault::app {

/**
 * @details Evalua el evento contra el estado actual. La seleccion del menu se
 * actualiza de forma circular y los eventos no admitidos conservan el estado y
 * devuelven EventNotAllowed.
 */
vault::domain::TransitionResult StateMachine::dispatch(const vault::domain::Event event) {
    const vault::domain::State previous = state_;

    switch (state_) {
        case vault::domain::State::Boot:
            if (event == vault::domain::Event::BootOk) {
                state_ = vault::domain::State::Locked;
                selected_menu_item_ = 0;
                return result(previous, vault::domain::Action::RenderLocked);
            }
            break;

        case vault::domain::State::Locked:
            if (event == vault::domain::Event::AuthSucceeded) {
                state_ = vault::domain::State::MainMenu;
                selected_menu_item_ = 0;
                return result(previous, vault::domain::Action::RenderMainMenu);
            }
            break;

        case vault::domain::State::MainMenu:
            if (event == vault::domain::Event::RotateClockwise) {
                selected_menu_item_ = (selected_menu_item_ + 1) % kMainMenuItemCount;
                return result(previous, vault::domain::Action::RenderSelection);
            }
            if (event == vault::domain::Event::RotateCounterClockwise) {
                selected_menu_item_ =
                    (selected_menu_item_ + kMainMenuItemCount - 1) % kMainMenuItemCount;
                return result(previous, vault::domain::Action::RenderSelection);
            }
            if (event == vault::domain::Event::Select) {
                if (selected_menu_item_ == kLogoutMenuIndex) {
                    state_ = vault::domain::State::Locked;
                    selected_menu_item_ = 0;
                    return result(previous, vault::domain::Action::ClearSession);
                }
                return result(previous, vault::domain::Action::FeatureUnavailable);
            }
            if (event == vault::domain::Event::Logout ||
                event == vault::domain::Event::InactivityTimeout) {
                state_ = vault::domain::State::Locked;
                selected_menu_item_ = 0;
                return result(previous, vault::domain::Action::ClearSession);
            }
            break;
    }

    return result(previous,
                  vault::domain::Action::None,
                  vault::domain::TransitionError::EventNotAllowed);
}

vault::domain::State StateMachine::state() const {
    return state_;
}

std::size_t StateMachine::selected_menu_item() const {
    return selected_menu_item_;
}

vault::domain::TransitionResult StateMachine::result(
    const vault::domain::State previous,
    const vault::domain::Action action,
    const vault::domain::TransitionError error) const {
    return {previous, state_, action, error};
}

}  // namespace vault::app
