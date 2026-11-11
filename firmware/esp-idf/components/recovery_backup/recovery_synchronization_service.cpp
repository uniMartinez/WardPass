/**
 * @file recovery_synchronization_service.cpp
 * @brief Coordinacion entre repositorio autenticado y respaldo removible.
 */
#include "vault/backup/recovery_synchronization_service.hpp"

#include <array>

#include "vault/crypto/crypto_service.hpp"
#include "vault/crypto/pbkdf2_policy.hpp"

namespace vault::backup {

RecoverySynchronizationService::RecoverySynchronizationService(
    RecoveryBackupStore& backup,
    RecoveryConfigurationStore& configuration,
    vault::repository::AccountRepository& repository,
    vault::auth::AuthenticationService& authentication)
    : backup_(backup),
      configuration_(configuration),
      repository_(repository),
      authentication_(authentication) {}

/**
 * @details Carga la configuracion, exporta una instantanea autenticada y pasa
 * imagen, wrapper y generacion a la transaccion A/B del medio.
 */
esp_err_t RecoverySynchronizationService::synchronize_explicit(
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t* comparison_image,
    const std::size_t comparison_image_capacity,
    std::uint8_t* verification_image,
    const std::size_t verification_image_capacity,
    RecoveryBackupSyncResult& sync_result) {
    sync_result = {};
    if (image == nullptr || comparison_image == nullptr ||
        verification_image == nullptr || image == comparison_image ||
        image == verification_image || comparison_image == verification_image) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_capacity < kRecoveryImageSize ||
        comparison_image_capacity < kRecoveryImageSize ||
        verification_image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!repository_.mounted() ||
        authentication_.state() != vault::auth::State::Unlocked) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    RecoveryEnvelopeParameters parameters{};
    std::array<std::uint8_t, kRecoveryWrapperSize> wrapper{};
    vault::repository::RepositorySnapshotSelection repository_selection{};
    esp_err_t result = authentication_.copy_vault_key(vault_key.data());
    if (result == ESP_OK) {
        result = configuration_.load(vault_key.data(), parameters,
                                     wrapper.data());
    }
    if (result == ESP_OK && parameters.pbkdf2_iterations !=
        vault::crypto::kProductPbkdf2Iterations) result = ESP_ERR_INVALID_STATE;
    if (result == ESP_OK) {
        result = repository_.export_authenticated_snapshot(
            image, image_capacity, comparison_image,
            comparison_image_capacity, repository_selection);
    }
    if (result == ESP_OK) {
        result = backup_.synchronize(
            repository_selection.authenticated_generation, parameters,
            vault_key.data(), image, kRecoveryImageSize, wrapper.data(),
            verification_image, verification_image_capacity, sync_result);
    }

    vault::crypto::CryptoService::secure_zero(vault_key.data(),
                                               vault_key.size());
    vault::crypto::CryptoService::secure_zero(wrapper.data(), wrapper.size());
    vault::crypto::CryptoService::secure_zero(&parameters,
                                               sizeof(parameters));
    vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
    vault::crypto::CryptoService::secure_zero(comparison_image,
                                               kRecoveryImageSize);
    vault::crypto::CryptoService::secure_zero(verification_image,
                                               kRecoveryImageSize);
    return result;
}

}  // namespace vault::backup
