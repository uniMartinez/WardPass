/**
 * @file session_credentials.hpp
 * @brief Politica comprobable de credencial UART por alimentacion.
 * @security No autentica la identidad fisica del sensor ni cifra UART.
 */
#pragma once

#include <cstdint>

#include "esp_err.h"

namespace vault::fingerprint {

struct SessionCredentials {
    std::uint32_t active{};
    std::uint32_t pending{};
    bool has_active{};
    bool has_pending{};
    bool pending_verified{};
};

struct SessionPreparation {
    esp_err_t result{ESP_ERR_INVALID_STATE};
    std::uint32_t credential{};
    bool used_factory{};
};

/**
 * @brief Prepara la credencial UART para la sesion actual.
 * @details El puerto proporciona VerifyPwd, SetPwd+VerifyPwd y el diario NVS.
 * No dispone de operaciones para borrar plantillas o cambiar etapas.
 * Una clave nueva se persiste ANTES de SetPwd para admitir RESET solo del ESP.
 */
template <typename Port>
SessionPreparation prepare_session_credentials(
    Port& port,
    const SessionCredentials& state,
    const bool initialized,
    const bool master_password_accepted,
    const bool compatibility_enabled) {
    SessionPreparation outcome{};
    if (!initialized || !master_password_accepted || !compatibility_enabled) {
        return outcome;
    }
    // Un diario incoherente impide adoptar la credencial de fabrica.
    if ((state.has_pending && state.pending == 0) ||
        (state.has_active && state.active == 0)) {
        return outcome;
    }

    bool selected_pending = false;
    if (state.has_pending && port.verify(state.pending) == ESP_OK) {
        outcome.credential = state.pending;
        selected_pending = true;
    } else if (state.has_active && port.verify(state.active) == ESP_OK) {
        outcome.credential = state.active;
    } else {
        outcome.result = port.verify(0);
        if (outcome.result != ESP_OK) return outcome;
        outcome.used_factory = true;
        if (state.has_pending) {
            outcome.credential = state.pending;
            selected_pending = true;
        } else if (state.has_active) {
            outcome.credential = state.active;
        } else {
            outcome.credential = port.generate_nonzero();
            if (outcome.credential == 0) {
                outcome.result = ESP_ERR_INVALID_STATE;
                return outcome;
            }
            outcome.result = port.save_pending(outcome.credential);
            if (outcome.result != ESP_OK) return outcome;
            selected_pending = true;
        }
        outcome.result = port.set_and_verify(outcome.credential);
        if (outcome.result != ESP_OK) return outcome;
    }

    if (selected_pending && !state.pending_verified) {
        outcome.result = port.mark_verified();
        if (outcome.result != ESP_OK) return outcome;
    }
    outcome.result = ESP_OK;
    return outcome;
}

}  // namespace vault::fingerprint
