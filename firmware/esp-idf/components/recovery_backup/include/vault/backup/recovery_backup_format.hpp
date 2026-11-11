/**
 * @file recovery_backup_format.hpp
 * @brief Formato binario autenticado del respaldo removible.
 * @ingroup recovery
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/crypto/crypto_service.hpp"

namespace vault::backup {

inline constexpr std::uint16_t kRecoveryFormatVersion = 1;
inline constexpr std::uint16_t kRecoveryKdfIdentifier = 1;
inline constexpr std::uint16_t kRecoveryKdfVersion = 1;
inline constexpr std::uint16_t kRecoveryManifestVersion = 1;

inline constexpr std::size_t kRecoveryLogicalBlockSize = 512;
inline constexpr std::size_t kRecoverySuperblockSize = 4096;
inline constexpr std::size_t kRecoverySlotSize = 131072;
inline constexpr std::size_t kRecoveryImageSize = 65536;
inline constexpr std::size_t kRecoveryWrapperSize = 48;
inline constexpr std::size_t kRecoveryReservedSize = 64464;
inline constexpr std::size_t kRecoveryCommitSize = 512;
inline constexpr std::size_t kRecoveryTotalSize = 266240;

inline constexpr std::uint32_t kRecoverySuperblockBlock = 0;
inline constexpr std::uint32_t kRecoverySlotABlock = 8;
inline constexpr std::uint32_t kRecoverySlotBBlock = 264;
inline constexpr std::uint32_t kRecoveryTotalBlocks = 520;
inline constexpr std::uint32_t kRecoverySlotBlocks = 256;
inline constexpr std::uint32_t kRecoveryImageBlockOffset = 1;
inline constexpr std::uint32_t kRecoveryWrapperByteOffset = 0x10200;
inline constexpr std::uint32_t kRecoveryCommitBlockOffset = 255;

inline constexpr std::uint32_t kRecoveryMinimumPbkdf2Iterations = 10'000;
inline constexpr std::uint32_t kRecoveryMaximumPbkdf2Iterations = 2'000'000;

inline constexpr std::size_t kRecoveryVaultIdSize = 16;
inline constexpr std::size_t kRecoverySaltSize = 16;
inline constexpr std::size_t kRecoveryKeySize = 32;

/** @brief Identifica una de las dos ranuras transaccionales del respaldo. */
enum class BackupSlot : std::uint8_t {
    A = 0,
    B = 1,
};

/**
 * @brief Parametros publicos necesarios para abrir el sobre de recuperacion.
 * @security Estos datos no son secretos, pero deben autenticarse antes de
 * aceptarse como configuracion valida.
 */
struct RecoveryEnvelopeParameters {
    std::array<std::uint8_t, kRecoveryVaultIdSize> vault_id{};
    std::uint16_t kdf_identifier{kRecoveryKdfIdentifier};
    std::uint16_t kdf_version{kRecoveryKdfVersion};
    std::array<std::uint8_t, kRecoverySaltSize> password_salt{};
    std::uint32_t pbkdf2_iterations{};
    std::array<std::uint8_t, kRecoverySaltSize> recovery_mix_salt{};
    std::array<std::uint8_t, vault::crypto::kGcmNonceSize> recovery_nonce{};
};

/** @brief Metadatos autenticados que describen una generacion del respaldo. */
struct RecoverySlotMetadata {
    std::uint64_t generation{};
    BackupSlot slot{BackupSlot::A};
    RecoveryEnvelopeParameters envelope{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> image_sha256{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> wrapper_sha256{};
};

/** @brief Observacion de apertura; no conserva claves ni bytes del sobre. */
struct RecoveryWrapperDiagnostic {
    const char* stage{"NO EJECUTADA"};
    vault::crypto::CryptoOperationDiagnostic crypto{};
};

/**
 * @brief Codifica y valida el formato binario del respaldo de recuperacion.
 *
 * Separa la inspeccion estructural previa a disponer de la Vault key de la
 * validacion criptografica que autoriza el uso de una imagen.
 */
class RecoveryBackupFormat final {
public:
    explicit RecoveryBackupFormat(vault::crypto::CryptoService& crypto);

    /**
     * @brief Escribe el superbloque que identifica el medio de recuperacion.
     * @param[out] output Buffer de salida.
     * @param output_capacity Capacidad del buffer en bytes.
     * @return `ESP_OK` si el superbloque cabe y se codifica correctamente.
     */
    [[nodiscard]] static esp_err_t encode_superblock(
        std::uint8_t* output,
        std::size_t output_capacity);
    /**
     * @brief Valida la estructura y version de un superbloque.
     * @param input Bytes que se deben inspeccionar.
     * @param input_size Cantidad de bytes disponibles.
     * @return `ESP_OK` si el superbloque es compatible y valido.
     */
    [[nodiscard]] static esp_err_t validate_superblock(
        const std::uint8_t* input,
        std::size_t input_size);

    /**
     * @brief Envuelve la Vault key con la contrasena y la clave de recuperacion.
     * @param parameters Parametros publicos del esquema de derivacion.
     * @param password Contrasena maestra en bytes.
     * @param password_size Longitud de la contrasena.
     * @param recovery_key Clave de recuperacion binaria.
     * @param vault_key Vault key que se debe proteger.
     * @param[out] wrapper Sobre autenticado resultante.
     * @return `ESP_OK` si la derivacion y el cifrado terminan correctamente.
     * @security El llamador conserva la responsabilidad de borrar las claves y
     * la contrasena cuando dejan de ser necesarias.
     */
    [[nodiscard]] esp_err_t create_wrapper(
        const RecoveryEnvelopeParameters& parameters,
        const std::uint8_t* password,
        std::size_t password_size,
        const std::uint8_t recovery_key[kRecoveryKeySize],
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        std::uint8_t wrapper[kRecoveryWrapperSize]) const;

    /**
     * @brief Autentica y abre un sobre de recuperacion.
     * @param parameters Parametros publicos asociados al sobre.
     * @param password Contrasena maestra en bytes.
     * @param password_size Longitud de la contrasena.
     * @param recovery_key Clave de recuperacion binaria.
     * @param wrapper Sobre autenticado que se debe abrir.
     * @param[out] vault_key Vault key recuperada solo si la autenticacion pasa.
     * @return `ESP_OK` si el sobre autentica y se descifra correctamente.
     */
    [[nodiscard]] esp_err_t open_wrapper(
        const RecoveryEnvelopeParameters& parameters,
        const std::uint8_t* password,
        std::size_t password_size,
        const std::uint8_t recovery_key[kRecoveryKeySize],
        const std::uint8_t wrapper[kRecoveryWrapperSize],
        std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        RecoveryWrapperDiagnostic* diagnostic = nullptr) const;

    [[nodiscard]] esp_err_t derive_backup_auth_key(
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        std::uint8_t output[vault::crypto::kSha256Size]) const;

    [[nodiscard]] esp_err_t encode_prepared_header(
        const RecoverySlotMetadata& metadata,
        const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
        std::uint8_t* output,
        std::size_t output_capacity) const;

    [[nodiscard]] esp_err_t validate_prepared_header(
        const std::uint8_t* input,
        std::size_t input_size,
        const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
        RecoverySlotMetadata& metadata) const;

    /**
     * @brief Inspecciona estructura, limites, CRC y campos reservados.
     * @param input Encabezado preparado que se debe inspeccionar.
     * @param input_size Cantidad de bytes disponibles.
     * @param[out] metadata Metadatos no autenticados obtenidos del encabezado.
     * @return `ESP_OK` si la representacion estructural es valida.
     * @warning No valida el HMAC del manifiesto. El resultado no autoriza por
     * si solo el uso del respaldo.
     */
    [[nodiscard]] esp_err_t inspect_prepared_header(
        const std::uint8_t* input,
        std::size_t input_size,
        RecoverySlotMetadata& metadata) const;

    [[nodiscard]] esp_err_t verify_payloads(
        const RecoverySlotMetadata& metadata,
        const std::uint8_t* image,
        std::size_t image_size,
        const std::uint8_t* wrapper,
        std::size_t wrapper_size) const;

    [[nodiscard]] esp_err_t encode_commit(
        const RecoverySlotMetadata& metadata,
        const std::uint8_t* prepared_header,
        std::size_t prepared_header_size,
        std::uint8_t* output,
        std::size_t output_capacity) const;

    [[nodiscard]] esp_err_t validate_commit(
        const std::uint8_t* input,
        std::size_t input_size,
        const RecoverySlotMetadata& metadata,
        const std::uint8_t* prepared_header,
        std::size_t prepared_header_size) const;

private:
    [[nodiscard]] esp_err_t derive_recovery_key(
        const RecoveryEnvelopeParameters& parameters,
        const std::uint8_t* password,
        std::size_t password_size,
        const std::uint8_t recovery_key[kRecoveryKeySize],
        std::uint8_t output[kRecoveryKeySize],
        RecoveryWrapperDiagnostic* diagnostic = nullptr) const;

    vault::crypto::CryptoService& crypto_;
};

static_assert(kRecoverySuperblockSize % kRecoveryLogicalBlockSize == 0);
static_assert(kRecoverySlotSize % kRecoveryLogicalBlockSize == 0);
static_assert(kRecoverySuperblockSize + 2 * kRecoverySlotSize ==
              kRecoveryTotalSize);
static_assert(kRecoveryTotalSize / kRecoveryLogicalBlockSize ==
              kRecoveryTotalBlocks);
static_assert(kRecoveryWrapperByteOffset + kRecoveryWrapperSize +
                  kRecoveryReservedSize ==
              kRecoveryCommitBlockOffset * kRecoveryLogicalBlockSize);
static_assert(kRecoveryImageBlockOffset * kRecoveryLogicalBlockSize +
                  kRecoveryImageSize ==
              kRecoveryWrapperByteOffset);

}  // namespace vault::backup
