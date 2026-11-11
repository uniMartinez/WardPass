/**
 * @file recovery_restore_service.hpp
 * @brief Restauracion autenticada de una boveda en un dispositivo nuevo.
 * @ingroup recovery
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/auth/authentication_service.hpp"
#include "vault/backup/recovery_backup_store.hpp"
#include "vault/backup/recovery_configuration_store.hpp"
#include "vault/backup/recovery_enrollment_service.hpp"
#include "vault/repository/account_repository.hpp"

namespace vault::backup {

/** @brief Estado final de una restauracion de dispositivo nuevo. */
struct RecoveryRestoreResult {
    bool restored{false};
    bool requires_new_biometrics{false};
    std::uint64_t authenticated_generation{};
    // Solo etiquetas estaticas y errores; no contiene material criptografico.
    const char* diagnostic_stage{"NO EJECUTADA"};
    RecoveryReadDiagnostic backup_diagnostic{};
};

/**
 * @brief Coordina la restauracion autenticada de una boveda completa.
 *
 * Abre el respaldo, valida su imagen, restaura las dos EEPROM y registra la
 * configuracion de autenticacion recuperada.
 */
class RecoveryRestoreService final {
public:
    RecoveryRestoreService(RecoveryBackupStore& backup,
                           RecoveryConfigurationStore& configuration,
                           vault::repository::AccountRepository& repository,
                           vault::auth::AuthenticationService& authentication);

    /**
     * @brief Restaura un respaldo en un dispositivo sin configurar.
     * @param master_password Contrasena usada al crear el respaldo.
     * @param password_size Longitud de la contrasena.
     * @param recovery_key Presentacion completa de la clave de recuperacion.
     * @param[out] image Buffer para la imagen seleccionada.
     * @param image_capacity Capacidad de `image`, al menos 65536 bytes.
     * @param[out] comparison_image Segundo buffer de imagen independiente.
     * @param comparison_image_capacity Capacidad del segundo buffer.
     * @param[out] eeprom_verification_block Buffer para releer un bloque.
     * @param eeprom_verification_block_capacity Capacidad, al menos 512 bytes.
     * @param[out] restore_result Resultado publicado al completar la operacion.
     * @return `ESP_OK` si la restauracion y sus verificaciones terminan.
     * @pre No debe existir una credencial maestra configurada.
     */
    [[nodiscard]] esp_err_t restore_new_device(
        const std::uint8_t* master_password,
        std::size_t password_size,
        const RecoveryKeyPresentation& recovery_key,
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t* comparison_image,
        std::size_t comparison_image_capacity,
        std::uint8_t* eeprom_verification_block,
        std::size_t eeprom_verification_block_capacity,
        RecoveryRestoreResult& restore_result);

private:
    [[nodiscard]] static bool same_envelope(
        const RecoveryEnvelopeParameters& left,
        const RecoveryEnvelopeParameters& right);

    RecoveryBackupStore& backup_;
    RecoveryConfigurationStore& configuration_;
    vault::repository::AccountRepository& repository_;
    vault::auth::AuthenticationService& authentication_;
};

}  // namespace vault::backup
