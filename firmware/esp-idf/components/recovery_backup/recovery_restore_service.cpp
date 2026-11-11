/**
 * @file recovery_restore_service.cpp
 * @brief Restauracion autenticada sobre un dispositivo sin configurar.
 */
#include "vault/backup/recovery_restore_service.hpp"

#include <array>
#include <cstring>

#include "vault/crypto/crypto_service.hpp"

namespace vault::backup {

RecoveryRestoreService::RecoveryRestoreService(
    RecoveryBackupStore& backup,
    RecoveryConfigurationStore& configuration,
    vault::repository::AccountRepository& repository,
    vault::auth::AuthenticationService& authentication)
    : backup_(backup),
      configuration_(configuration),
      repository_(repository),
      authentication_(authentication) {}

bool RecoveryRestoreService::same_envelope(
    const RecoveryEnvelopeParameters& left,
    const RecoveryEnvelopeParameters& right) {
    return left.vault_id == right.vault_id &&
           left.kdf_identifier == right.kdf_identifier &&
           left.kdf_version == right.kdf_version &&
           left.password_salt == right.password_salt &&
           left.pbkdf2_iterations == right.pbkdf2_iterations &&
           left.recovery_mix_salt == right.recovery_mix_salt &&
           left.recovery_nonce == right.recovery_nonce;
}

/**
 * @details Recupera la Vault key desde el medio, valida y restaura la imagen,
 * configura la nueva clave maestra y obliga a enrolar biometrias locales.
 */
esp_err_t RecoveryRestoreService::restore_new_device(
    const std::uint8_t* master_password,
    const std::size_t password_size,
    const RecoveryKeyPresentation& recovery_key,
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t* comparison_image,
    const std::size_t comparison_image_capacity,
    std::uint8_t* eeprom_verification_block,
    const std::size_t eeprom_verification_block_capacity,
    RecoveryRestoreResult& restore_result) {
    restore_result = {};
    restore_result.diagnostic_stage = "ARGUMENTOS";
    if (master_password == nullptr || password_size == 0 ||
        password_size > vault::auth::AuthenticationService::kMaxPasswordSize ||
        image == nullptr || comparison_image == nullptr ||
        eeprom_verification_block == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    restore_result.diagnostic_stage = "ESTADO DESTINO";
    if (authentication_.configured() || repository_.mounted()) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kRecoveryKeySize> decoded_recovery_key{};
    std::array<std::uint8_t, kRecoveryWrapperSize> wrapper{};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    RecoveryBackupSelection selection{};
    restore_result.diagnostic_stage = "FORMATO 13 GRUPOS";
    esp_err_t result = RecoveryEnrollmentService::decode_recovery_key(
        recovery_key, decoded_recovery_key.data());
    if (result == ESP_OK) {
        restore_result.diagnostic_stage = "LEER RESPALDO";
        result = backup_.recover_latest(
            master_password, password_size, decoded_recovery_key.data(), image,
            image_capacity, comparison_image, comparison_image_capacity,
            wrapper.data(), vault_key.data(), selection);
        restore_result.backup_diagnostic = backup_.last_recovery_diagnostic();
        if (result != ESP_OK) {
            restore_result.diagnostic_stage = restore_result.backup_diagnostic.stage;
        }
    }

    bool configuration_exists = false;
    if (result == ESP_OK) {
        restore_result.diagnostic_stage = "CONFIG EXISTE";
        result = configuration_.record_exists(configuration_exists);
    }
    RecoveryEnvelopeParameters stored_parameters{};
    std::array<std::uint8_t, kRecoveryWrapperSize> stored_wrapper{};
    if (result == ESP_OK && configuration_exists) {
        restore_result.diagnostic_stage = "CONFIG VALIDAR";
        result = configuration_.load(vault_key.data(), stored_parameters,
                                     stored_wrapper.data());
        if (result == ESP_OK &&
            (!same_envelope(stored_parameters, selection.metadata.envelope) ||
             !vault::crypto::CryptoService::constant_time_equal(
                 stored_wrapper.data(), wrapper.data(), wrapper.size()))) {
            result = ESP_ERR_INVALID_STATE;
        }
    }
    if (result == ESP_OK && !configuration_exists) {
        restore_result.diagnostic_stage = "CONFIG GUARDAR";
        result = configuration_.save(selection.metadata.envelope,
                                     wrapper.data(), vault_key.data());
    }
    if (result == ESP_OK) {
        restore_result.diagnostic_stage = "RESTAURAR EEPROM";
        result = repository_.restore_authenticated_snapshot(
            image, kRecoveryImageSize, vault_key.data(),
            eeprom_verification_block, eeprom_verification_block_capacity);
        if (result != ESP_OK) {
            restore_result.diagnostic_stage = repository_.last_restore_stage();
        }
    }
    if (result == ESP_OK) {
        restore_result.diagnostic_stage = "AUTH RESTAURAR";
        repository_.unmount();
        result = authentication_.restore_master_password(
            reinterpret_cast<const char*>(master_password), password_size,
            vault_key.data());
    }
    if (result == ESP_OK) {
        restore_result.diagnostic_stage = "COMPLETA";
        restore_result.restored = true;
        restore_result.requires_new_biometrics = true;
        restore_result.authenticated_generation =
            selection.metadata.generation;
    } else if (repository_.mounted()) {
        repository_.unmount();
    }

    vault::crypto::CryptoService::secure_zero(decoded_recovery_key.data(),
                                               decoded_recovery_key.size());
    vault::crypto::CryptoService::secure_zero(wrapper.data(), wrapper.size());
    vault::crypto::CryptoService::secure_zero(vault_key.data(),
                                               vault_key.size());
    vault::crypto::CryptoService::secure_zero(stored_wrapper.data(),
                                               stored_wrapper.size());
    if (image != nullptr && image_capacity >= kRecoveryImageSize) {
        vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
    }
    if (comparison_image != nullptr &&
        comparison_image_capacity >= kRecoveryImageSize) {
        vault::crypto::CryptoService::secure_zero(comparison_image,
                                                   kRecoveryImageSize);
    }
    if (eeprom_verification_block != nullptr &&
        eeprom_verification_block_capacity >=
            vault::storage::eeprom_map::kBlockSize) {
        vault::crypto::CryptoService::secure_zero(
            eeprom_verification_block,
            vault::storage::eeprom_map::kBlockSize);
    }
    return result;
}

}  // namespace vault::backup
