/**
 * @file password_generator.hpp
 * @brief Generador criptografico de contrasenas sin sesgo modular.
 * @ingroup repository
 */
#pragma once

#include <cstddef>

#include "esp_err.h"

#include "vault/crypto/crypto_service.hpp"

namespace vault::repository {

/**
 * @brief Genera contrasenas con el CSPRNG de CryptoService.
 *
 * El indice de cada caracter se obtiene mediante rechazo para evitar sesgo
 * modular en alfabetos cuyo tamano no divide el rango del byte aleatorio.
 */
class PasswordGenerator final {
public:
    static constexpr std::size_t kMinimumLength = 16;
    static constexpr std::size_t kMaximumLength = 64;

    explicit PasswordGenerator(vault::crypto::CryptoService& crypto);

    /**
     * @brief Genera una contrasena y agrega el terminador nulo.
     * @param length Numero de caracteres solicitado.
     * @param[out] output Buffer que recibira la contrasena.
     * @param output_capacity Capacidad de `output`, incluido el terminador.
     * @return `ESP_OK` si la longitud es valida y el CSPRNG responde.
     */
    [[nodiscard]] esp_err_t generate(std::size_t length,
                                     char* output,
                                     std::size_t output_capacity) const;

private:
    [[nodiscard]] esp_err_t unbiased_index(std::size_t upper_bound,
                                           std::size_t& index) const;

    vault::crypto::CryptoService& crypto_;
};

}  // namespace vault::repository
