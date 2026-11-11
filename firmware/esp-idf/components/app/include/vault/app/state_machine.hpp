/**
 * @file state_machine.hpp
 * @brief Maquina de estados independiente del hardware.
 * @ingroup application
 */
#pragma once

#include <cstddef>

#include "vault/domain/event.hpp"

namespace vault::app {

/** @brief Implementa las transiciones puras entre arranque, bloqueo y menu. */
class StateMachine final {
public:
    static constexpr std::size_t kMainMenuItemCount = 7;
    static constexpr std::size_t kLogoutMenuIndex = 6;

    /** @brief Aplica un evento y devuelve estado, accion y error resultantes. */
    [[nodiscard]] vault::domain::TransitionResult dispatch(vault::domain::Event event);
    /** @return Estado actual. */
    [[nodiscard]] vault::domain::State state() const;
    /** @return Indice seleccionado en el menu principal. */
    [[nodiscard]] std::size_t selected_menu_item() const;

private:
    [[nodiscard]] vault::domain::TransitionResult result(
        vault::domain::State previous,
        vault::domain::Action action,
        vault::domain::TransitionError error = vault::domain::TransitionError::None) const;

    vault::domain::State state_{vault::domain::State::Boot};
    std::size_t selected_menu_item_{0};
};

}  // namespace vault::app
