/**
 * @file event.hpp
 * @brief Eventos, estados y resultados de transicion del dominio.
 * @ingroup application
 */
#pragma once

#include <cstdint>

namespace vault::domain {

/** @brief Entradas normalizadas que consume la maquina de estados. */
enum class Event : std::uint8_t {
    BootOk,
    RotateClockwise,
    RotateCounterClockwise,
    Select,
    DoubleSelect,
    LongSelect,
    AuthSucceeded,
    Logout,
    InactivityTimeout,
};

/** @brief Estados de alto nivel de la aplicacion. */
enum class State : std::uint8_t {
    Boot,
    Locked,
    MainMenu,
};

/** @brief Efecto que el controlador debe ejecutar tras una transicion. */
enum class Action : std::uint8_t {
    None,
    RenderLocked,
    RenderMainMenu,
    RenderSelection,
    ClearSession,
    FeatureUnavailable,
};

/** @brief Resultado de validar un evento contra el estado actual. */
enum class TransitionError : std::uint8_t {
    None,
    EventNotAllowed,
};

/** @brief Transicion completa calculada por StateMachine. */
struct TransitionResult {
    State previous_state;
    State next_state;
    Action action;
    TransitionError error;
};

}  // namespace vault::domain
