/**
 * @file recovery_backup_store.hpp
 * @brief Transacciones A/B y seleccion autenticada de respaldos raw.
 * @ingroup recovery
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/backup/raw_block_device.hpp"
#include "vault/backup/recovery_backup_format.hpp"

namespace vault::backup {

/** @brief Seleccion autenticada de la generacion mas reciente. */
struct RecoveryBackupSelection {
    bool valid{false};
    RecoverySlotMetadata metadata{};
};

/** @brief Resultado observable de una sincronizacion del respaldo. */
struct RecoveryBackupSyncResult {
    bool written{false};
    RecoverySlotMetadata metadata{};
};

/** @brief Observacion no secreta; no interviene en la seleccion de respaldos. */
struct RecoverySlotDiagnostic {
    bool attempted{false};
    const char* stage{"NO EJECUTADA"};
    esp_err_t result{ESP_OK};
    RecoveryWrapperDiagnostic wrapper{};
    bool wrapper_hash_attempted{false};
    esp_err_t wrapper_hash_result{ESP_OK};
    bool wrapper_hash_matches{false};
};

struct RecoveryReadDiagnostic {
    const char* stage{"NO EJECUTADA"};
    std::array<RecoverySlotDiagnostic, 2> slots{};
};

/**
 * @brief Administra commits A/B autenticados sobre un RawBlockDevice.
 *
 * Una ranura nueva se publica solo despues de escribir y verificar sus datos.
 * La seleccion de la ultima generacion exige validacion criptografica.
 */
class RecoveryBackupStore final {
public:
    RecoveryBackupStore(RawBlockDevice& blocks,
                        vault::crypto::CryptoService& crypto);

    [[nodiscard]] const RecoveryReadDiagnostic& last_recovery_diagnostic() const {
        return recovery_diagnostic_;
    }

    /**
     * @brief Crea explicitamente la estructura del medio de recuperacion.
     * @return `ESP_OK` si el superbloque se escribe y valida.
     * @warning Las operaciones de lectura y sincronizacion no llaman este
     * metodo automaticamente.
     */
    [[nodiscard]] esp_err_t format_media();

    /** @return `ESP_OK` si el medio contiene un superbloque valido. */
    [[nodiscard]] esp_err_t validate_media();

    /**
     * @brief Carga la generacion autenticada mas reciente con una Vault key.
     * @param vault_key Clave que autentica el manifiesto.
     * @param[out] image Imagen completa del repositorio.
     * @param image_capacity Capacidad de `image` en bytes.
     * @param[out] wrapper Sobre de recuperacion almacenado con la imagen.
     * @param[out] selection Ranura y generacion seleccionadas.
     * @return `ESP_OK` si se encuentra y valida una generacion utilizable.
     */
    [[nodiscard]] esp_err_t load_latest(
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t wrapper[kRecoveryWrapperSize],
        RecoveryBackupSelection& selection);

    /**
     * @brief Recupera la ultima imagen valida para un dispositivo nuevo.
     * @param master_password Contrasena maestra en bytes.
     * @param password_size Longitud de la contrasena.
     * @param recovery_key Clave de recuperacion binaria.
     * @param[out] image Imagen seleccionada.
     * @param image_capacity Capacidad de `image`.
     * @param[out] comparison_image Buffer independiente para comparar ranuras.
     * @param comparison_image_capacity Capacidad del buffer de comparacion.
     * @param[out] wrapper Sobre asociado a la imagen.
     * @param[out] vault_key Vault key recuperada y autenticada.
     * @param[out] selection Ranura y generacion seleccionadas.
     * @return `ESP_OK` despues de validar GCM, HMAC, hashes y commit.
     * @warning Los metadatos previos a abrir el sobre no estan autenticados.
     */
    [[nodiscard]] esp_err_t recover_latest(
        const std::uint8_t* master_password,
        std::size_t password_size,
        const std::uint8_t recovery_key[kRecoveryKeySize],
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t* comparison_image,
        std::size_t comparison_image_capacity,
        std::uint8_t wrapper[kRecoveryWrapperSize],
        std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        RecoveryBackupSelection& selection);

    /**
     * @brief Publica una imagen autenticada en la ranura A/B inactiva.
     * @param authenticated_repository_generation Generacion del repositorio.
     * @param envelope Parametros publicos del sobre.
     * @param vault_key Clave que autentica el respaldo.
     * @param image Imagen completa del repositorio.
     * @param image_size Longitud exacta de la imagen.
     * @param wrapper Sobre de recuperacion asociado.
     * @param[out] verification_image Buffer usado para releer la escritura.
     * @param verification_image_capacity Capacidad del buffer de verificacion.
     * @param[out] sync_result Informa si se escribio una generacion.
     * @return `ESP_OK` si la copia existente o la nueva quedan verificadas.
     */
    [[nodiscard]] esp_err_t synchronize(
        std::uint64_t authenticated_repository_generation,
        const RecoveryEnvelopeParameters& envelope,
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        const std::uint8_t* image,
        std::size_t image_size,
        const std::uint8_t wrapper[kRecoveryWrapperSize],
        std::uint8_t* verification_image,
        std::size_t verification_image_capacity,
        RecoveryBackupSyncResult& sync_result);

private:
    struct SlotCandidate {
        bool valid{false};
        RecoverySlotMetadata metadata{};
        std::array<std::uint8_t, kRecoveryLogicalBlockSize> header{};
    };

    struct RecoverySlotCandidate : SlotCandidate {
        std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    };

    [[nodiscard]] static std::uint32_t first_block(BackupSlot slot);
    [[nodiscard]] esp_err_t read_candidate(
        BackupSlot slot,
        const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t wrapper[kRecoveryWrapperSize],
        SlotCandidate& candidate);
    [[nodiscard]] esp_err_t choose_latest(
        const SlotCandidate& a,
        const SlotCandidate& b,
        const SlotCandidate*& latest) const;
    [[nodiscard]] esp_err_t read_recovery_candidate(
        BackupSlot slot,
        const std::uint8_t* master_password,
        std::size_t password_size,
        const std::uint8_t recovery_key[kRecoveryKeySize],
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t wrapper[kRecoveryWrapperSize],
        RecoverySlotCandidate& candidate,
        RecoverySlotDiagnostic& diagnostic);
    [[nodiscard]] esp_err_t write_verified_slot(
        const RecoverySlotMetadata& metadata,
        const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
        const std::uint8_t* image,
        const std::uint8_t wrapper[kRecoveryWrapperSize],
        std::uint8_t* verification_image,
        std::size_t verification_image_capacity);
    [[nodiscard]] esp_err_t read_wrapper_and_reserved(
        BackupSlot slot,
        std::uint8_t wrapper[kRecoveryWrapperSize]);

    RawBlockDevice& blocks_;
    vault::crypto::CryptoService& crypto_;
    RecoveryBackupFormat format_;
    RecoveryReadDiagnostic recovery_diagnostic_{};
};

}  // namespace vault::backup
