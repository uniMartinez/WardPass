/**
 * @file recovery_backup_format.cpp
 * @brief Codificacion autenticada del medio raw de recuperacion.
 */
#include "vault/backup/recovery_backup_format.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace vault::backup {
namespace {

constexpr std::array<std::uint8_t, 8> kSuperblockMagic{
    'G', 'V', 'B', 'K', 'S', 'B', '1', 0};
constexpr std::array<std::uint8_t, 4> kHeaderMagic{'G', 'V', 'B', '1'};
constexpr std::array<std::uint8_t, 4> kCommitMagic{'G', 'V', 'C', '1'};
constexpr std::array<std::uint8_t, 4> kManifestMagic{'G', 'V', 'M', '1'};
constexpr std::array<std::uint8_t, 4> kWrapperAadMagic{'G', 'V', 'W', '1'};
constexpr std::array<std::uint8_t, 22> kWrapperContext{
    'v', 'a', 'u', 'l', 't', '/', 'r', 'e', 'c', 'o', 'v', 'e', 'r', 'y',
    '/', 'w', 'r', 'a', 'p', '/', 'v', '1'};
constexpr std::array<std::uint8_t, 26> kManifestKeyContext{
    'v', 'a', 'u', 'l', 't', '/', 'r', 'e', 'c', 'o', 'v', 'e', 'r', 'y',
    '/', 'm', 'a', 'n', 'i', 'f', 'e', 's', 't', '/', 'v', '1'};

constexpr std::size_t kSuperblockHeaderSize = 64;
constexpr std::size_t kSuperblockCrcOffset = 60;
constexpr std::size_t kManifestSize = 124;
constexpr std::size_t kWrapperAadSize = 94;
constexpr std::size_t kHeaderCrcOffset = 216;
constexpr std::size_t kHeaderReservedOffset = 220;
constexpr std::size_t kCommitCrcOffset = 96;
constexpr std::size_t kCommitReservedOffset = 100;
constexpr std::uint8_t kPreparedState = 1;

namespace header_offset {
constexpr std::size_t kMagic = 0;
constexpr std::size_t kVersion = 4;
constexpr std::size_t kHeaderSize = 6;
constexpr std::size_t kGeneration = 8;
constexpr std::size_t kSlot = 16;
constexpr std::size_t kState = 17;
constexpr std::size_t kKdfIdentifier = 18;
constexpr std::size_t kKdfVersion = 20;
constexpr std::size_t kManifestVersion = 22;
constexpr std::size_t kImageLength = 24;
constexpr std::size_t kWrapperLength = 28;
constexpr std::size_t kLogicalBlockSize = 32;
constexpr std::size_t kSlotSize = 36;
constexpr std::size_t kImageOffset = 40;
constexpr std::size_t kWrapperOffset = 44;
constexpr std::size_t kReservedLength = 48;
constexpr std::size_t kCommitOffset = 52;
constexpr std::size_t kVaultId = 56;
constexpr std::size_t kPasswordSalt = 72;
constexpr std::size_t kPbkdf2Iterations = 88;
constexpr std::size_t kRecoveryMixSalt = 92;
constexpr std::size_t kRecoveryNonce = 108;
constexpr std::size_t kImageHash = 120;
constexpr std::size_t kWrapperHash = 152;
constexpr std::size_t kManifestHmac = 184;
}  // namespace header_offset

constexpr std::uint32_t kCrc32Polynomial = 0xEDB88320U;

void put_u16(std::uint8_t* output, const std::uint16_t value) {
    output[0] = static_cast<std::uint8_t>(value);
    output[1] = static_cast<std::uint8_t>(value >> 8U);
}

void put_u32(std::uint8_t* output, const std::uint32_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        output[index] = static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

void put_u64(std::uint8_t* output, const std::uint64_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        output[index] = static_cast<std::uint8_t>(value >> (index * 8U));
    }
}

std::uint16_t get_u16(const std::uint8_t* input) {
    return static_cast<std::uint16_t>(input[0]) |
           (static_cast<std::uint16_t>(input[1]) << 8U);
}

std::uint32_t get_u32(const std::uint8_t* input) {
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        value |= static_cast<std::uint32_t>(input[index]) << (index * 8U);
    }
    return value;
}

std::uint64_t get_u64(const std::uint8_t* input) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        value |= static_cast<std::uint64_t>(input[index]) << (index * 8U);
    }
    return value;
}

std::uint32_t crc32_iso_hdlc(const std::uint8_t* input,
                             const std::size_t input_size) {
    std::uint32_t crc = 0xFFFFFFFFU;
    for (std::size_t offset = 0; offset < input_size; ++offset) {
        crc ^= input[offset];
        for (std::size_t bit = 0; bit < 8; ++bit) {
            const std::uint32_t mask =
                0U - static_cast<std::uint32_t>(crc & 1U);
            crc = (crc >> 1U) ^ (kCrc32Polynomial & mask);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

bool all_zero(const std::uint8_t* input, const std::size_t input_size) {
    return std::all_of(input, input + input_size,
                       [](const std::uint8_t value) { return value == 0; });
}

bool valid_slot(const BackupSlot slot) {
    return slot == BackupSlot::A || slot == BackupSlot::B;
}

bool valid_parameters(const RecoveryEnvelopeParameters& parameters) {
    return parameters.kdf_identifier == kRecoveryKdfIdentifier &&
           parameters.kdf_version == kRecoveryKdfVersion &&
           parameters.pbkdf2_iterations >= kRecoveryMinimumPbkdf2Iterations &&
           parameters.pbkdf2_iterations <= kRecoveryMaximumPbkdf2Iterations &&
           !all_zero(parameters.vault_id.data(), parameters.vault_id.size()) &&
           !all_zero(parameters.password_salt.data(),
                     parameters.password_salt.size()) &&
           !all_zero(parameters.recovery_mix_salt.data(),
                     parameters.recovery_mix_salt.size()) &&
           !all_zero(parameters.recovery_nonce.data(),
                     parameters.recovery_nonce.size());
}

void encode_wrapper_aad(const RecoveryEnvelopeParameters& parameters,
                        std::array<std::uint8_t, kWrapperAadSize>& aad) {
    aad.fill(0);
    std::copy(kWrapperAadMagic.begin(), kWrapperAadMagic.end(), aad.begin());
    std::copy(parameters.vault_id.begin(), parameters.vault_id.end(),
              aad.begin() + 4);
    put_u16(aad.data() + 20, parameters.kdf_identifier);
    put_u16(aad.data() + 22, parameters.kdf_version);
    std::copy(parameters.password_salt.begin(), parameters.password_salt.end(),
              aad.begin() + 24);
    put_u32(aad.data() + 40, parameters.pbkdf2_iterations);
    std::copy(parameters.recovery_mix_salt.begin(),
              parameters.recovery_mix_salt.end(), aad.begin() + 44);
    std::copy(parameters.recovery_nonce.begin(),
              parameters.recovery_nonce.end(), aad.begin() + 60);
    std::copy(kWrapperContext.begin(), kWrapperContext.end(), aad.begin() + 72);
}

void encode_manifest(const RecoverySlotMetadata& metadata,
                     std::array<std::uint8_t, kManifestSize>& manifest) {
    manifest.fill(0);
    std::copy(kManifestMagic.begin(), kManifestMagic.end(), manifest.begin());
    put_u16(manifest.data() + 4, kRecoveryManifestVersion);
    put_u16(manifest.data() + 6, kRecoveryFormatVersion);
    std::copy(metadata.envelope.vault_id.begin(),
              metadata.envelope.vault_id.end(), manifest.begin() + 8);
    put_u64(manifest.data() + 24, metadata.generation);
    put_u32(manifest.data() + 32, kRecoveryLogicalBlockSize);
    put_u32(manifest.data() + 36, kRecoverySlotSize);
    put_u32(manifest.data() + 40, kRecoveryImageSize);
    manifest[44] = static_cast<std::uint8_t>(metadata.slot);
    std::copy(metadata.image_sha256.begin(), metadata.image_sha256.end(),
              manifest.begin() + 48);
    std::copy(metadata.wrapper_sha256.begin(), metadata.wrapper_sha256.end(),
              manifest.begin() + 80);
    put_u32(manifest.data() + 112, kRecoveryWrapperByteOffset);
    put_u32(manifest.data() + 116, kRecoveryWrapperSize);
    put_u32(manifest.data() + 120,
            kRecoveryCommitBlockOffset * kRecoveryLogicalBlockSize);
}

void decode_metadata(const std::uint8_t* input,
                     RecoverySlotMetadata& metadata) {
    metadata = {};
    metadata.generation = get_u64(input + header_offset::kGeneration);
    metadata.slot = static_cast<BackupSlot>(input[header_offset::kSlot]);
    metadata.envelope.kdf_identifier =
        get_u16(input + header_offset::kKdfIdentifier);
    metadata.envelope.kdf_version =
        get_u16(input + header_offset::kKdfVersion);
    std::copy_n(input + header_offset::kVaultId,
                metadata.envelope.vault_id.size(),
                metadata.envelope.vault_id.begin());
    std::copy_n(input + header_offset::kPasswordSalt,
                metadata.envelope.password_salt.size(),
                metadata.envelope.password_salt.begin());
    metadata.envelope.pbkdf2_iterations =
        get_u32(input + header_offset::kPbkdf2Iterations);
    std::copy_n(input + header_offset::kRecoveryMixSalt,
                metadata.envelope.recovery_mix_salt.size(),
                metadata.envelope.recovery_mix_salt.begin());
    std::copy_n(input + header_offset::kRecoveryNonce,
                metadata.envelope.recovery_nonce.size(),
                metadata.envelope.recovery_nonce.begin());
    std::copy_n(input + header_offset::kImageHash,
                metadata.image_sha256.size(), metadata.image_sha256.begin());
    std::copy_n(input + header_offset::kWrapperHash,
                metadata.wrapper_sha256.size(), metadata.wrapper_sha256.begin());
}

}  // namespace

RecoveryBackupFormat::RecoveryBackupFormat(
    vault::crypto::CryptoService& crypto)
    : crypto_(crypto) {}

esp_err_t RecoveryBackupFormat::encode_superblock(
    std::uint8_t* output,
    const std::size_t output_capacity) {
    if (output == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (output_capacity < kRecoverySuperblockSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::memset(output, 0, kRecoverySuperblockSize);
    std::copy(kSuperblockMagic.begin(), kSuperblockMagic.end(), output);
    put_u16(output + 8, kRecoveryFormatVersion);
    put_u16(output + 10, kSuperblockHeaderSize);
    put_u32(output + 12, kRecoveryLogicalBlockSize);
    put_u32(output + 16, kRecoveryTotalBlocks);
    put_u32(output + 20,
            kRecoverySuperblockSize / kRecoveryLogicalBlockSize);
    put_u32(output + 24, kRecoverySlotBlocks);
    put_u32(output + 28, kRecoverySlotABlock);
    put_u32(output + 32, kRecoverySlotBBlock);
    put_u16(output + 36, 2);
    put_u32(output + kSuperblockCrcOffset,
            crc32_iso_hdlc(output, kSuperblockCrcOffset));
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::validate_superblock(
    const std::uint8_t* input,
    const std::size_t input_size) {
    if (input == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (input_size != kRecoverySuperblockSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!std::equal(kSuperblockMagic.begin(), kSuperblockMagic.end(), input) ||
        get_u16(input + 8) != kRecoveryFormatVersion ||
        get_u16(input + 10) != kSuperblockHeaderSize ||
        get_u32(input + 12) != kRecoveryLogicalBlockSize ||
        get_u32(input + 16) != kRecoveryTotalBlocks ||
        get_u32(input + 20) !=
            kRecoverySuperblockSize / kRecoveryLogicalBlockSize ||
        get_u32(input + 24) != kRecoverySlotBlocks ||
        get_u32(input + 28) != kRecoverySlotABlock ||
        get_u32(input + 32) != kRecoverySlotBBlock ||
        get_u16(input + 36) != 2 ||
        !all_zero(input + 38, kSuperblockCrcOffset - 38) ||
        get_u32(input + kSuperblockCrcOffset) !=
            crc32_iso_hdlc(input, kSuperblockCrcOffset) ||
        !all_zero(input + kSuperblockHeaderSize,
                  kRecoverySuperblockSize - kSuperblockHeaderSize)) {
        return ESP_ERR_INVALID_CRC;
    }
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::derive_recovery_key(
    const RecoveryEnvelopeParameters& parameters,
    const std::uint8_t* password,
    const std::size_t password_size,
    const std::uint8_t recovery_key[kRecoveryKeySize],
    std::uint8_t output[kRecoveryKeySize],
    RecoveryWrapperDiagnostic* diagnostic) const {
    if (diagnostic != nullptr) diagnostic->stage = "PARAMETROS KDF";
    if (!valid_parameters(parameters) || password == nullptr ||
        password_size == 0 || recovery_key == nullptr || output == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::array<std::uint8_t, kRecoveryKeySize> password_key{};
    std::array<std::uint8_t, 2 * kRecoveryKeySize> ikm{};
    if (diagnostic != nullptr) diagnostic->stage = "PBKDF2";
    esp_err_t result = crypto_.pbkdf2_sha256(
        password, password_size, parameters.password_salt.data(),
        parameters.password_salt.size(), parameters.pbkdf2_iterations,
        password_key.data(), password_key.size(),
        diagnostic != nullptr ? &diagnostic->crypto : nullptr);
    if (diagnostic != nullptr && result != ESP_OK) {
        diagnostic->stage = diagnostic->crypto.stage;
    }
    if (result == ESP_OK) {
        std::copy_n(recovery_key, kRecoveryKeySize, ikm.begin());
        std::copy(password_key.begin(), password_key.end(),
                  ikm.begin() + kRecoveryKeySize);
        if (diagnostic != nullptr) diagnostic->stage = "HKDF";
        result = crypto_.hkdf_sha256(
            ikm.data(), ikm.size(), parameters.recovery_mix_salt.data(),
            parameters.recovery_mix_salt.size(), kWrapperContext.data(),
            kWrapperContext.size(), output, kRecoveryKeySize,
            diagnostic != nullptr ? &diagnostic->crypto : nullptr);
        if (diagnostic != nullptr && result != ESP_OK) {
            diagnostic->stage = diagnostic->crypto.stage;
        }
    }
    vault::crypto::CryptoService::secure_zero(password_key.data(),
                                               password_key.size());
    vault::crypto::CryptoService::secure_zero(ikm.data(), ikm.size());
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(output, kRecoveryKeySize);
    }
    return result;
}

/**
 * @details Combina material derivado de la contrasena y de la Recovery key para
 * cifrar la Vault key con AES-GCM y autenticar los parametros del sobre.
 */
esp_err_t RecoveryBackupFormat::create_wrapper(
    const RecoveryEnvelopeParameters& parameters,
    const std::uint8_t* password,
    const std::size_t password_size,
    const std::uint8_t recovery_key[kRecoveryKeySize],
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    std::uint8_t wrapper[kRecoveryWrapperSize]) const {
    if (vault_key == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::array<std::uint8_t, kRecoveryKeySize> key{};
    std::array<std::uint8_t, kWrapperAadSize> aad{};
    esp_err_t result = derive_recovery_key(parameters, password, password_size,
                                            recovery_key, key.data());
    std::size_t output_size = 0;
    if (result == ESP_OK) {
        encode_wrapper_aad(parameters, aad);
        result = crypto_.aes256_gcm_encrypt(
            key.data(), parameters.recovery_nonce.data(), aad.data(), aad.size(),
            vault_key, vault::crypto::kAes256KeySize, wrapper,
            kRecoveryWrapperSize, output_size);
    }
    vault::crypto::CryptoService::secure_zero(key.data(), key.size());
    vault::crypto::CryptoService::secure_zero(aad.data(), aad.size());
    if (result != ESP_OK || output_size != kRecoveryWrapperSize) {
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::open_wrapper(
    const RecoveryEnvelopeParameters& parameters,
    const std::uint8_t* password,
    const std::size_t password_size,
    const std::uint8_t recovery_key[kRecoveryKeySize],
    const std::uint8_t wrapper[kRecoveryWrapperSize],
    std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    RecoveryWrapperDiagnostic* diagnostic) const {
    if (diagnostic != nullptr) {
        *diagnostic = {};
        diagnostic->stage = "SOBRE ARGUMENTOS";
    }
    if (wrapper == nullptr || vault_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::array<std::uint8_t, kRecoveryKeySize> key{};
    std::array<std::uint8_t, kWrapperAadSize> aad{};
    esp_err_t result = derive_recovery_key(parameters, password, password_size,
                                            recovery_key, key.data(), diagnostic);
    std::size_t output_size = 0;
    if (result == ESP_OK) {
        if (diagnostic != nullptr) diagnostic->stage = "AES GCM";
        encode_wrapper_aad(parameters, aad);
        result = crypto_.aes256_gcm_decrypt(
            key.data(), parameters.recovery_nonce.data(), aad.data(), aad.size(),
            wrapper, kRecoveryWrapperSize, vault_key,
            vault::crypto::kAes256KeySize, output_size,
            diagnostic != nullptr ? &diagnostic->crypto : nullptr);
        if (diagnostic != nullptr) diagnostic->stage = diagnostic->crypto.stage;
    }
    vault::crypto::CryptoService::secure_zero(key.data(), key.size());
    vault::crypto::CryptoService::secure_zero(aad.data(), aad.size());
    if (result != ESP_OK || output_size != vault::crypto::kAes256KeySize) {
        if (diagnostic != nullptr && result == ESP_OK) {
            diagnostic->stage = "LONGITUD VAULT KEY";
        }
        vault::crypto::CryptoService::secure_zero(
            vault_key, vault::crypto::kAes256KeySize);
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }
    if (diagnostic != nullptr) diagnostic->stage = "COMPLETA";
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::derive_backup_auth_key(
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    std::uint8_t output[vault::crypto::kSha256Size]) const {
    if (vault_key == nullptr || output == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    return crypto_.hkdf_sha256(
        vault_key, vault::crypto::kAes256KeySize, nullptr, 0,
        kManifestKeyContext.data(), kManifestKeyContext.size(), output,
        vault::crypto::kSha256Size);
}

esp_err_t RecoveryBackupFormat::encode_prepared_header(
    const RecoverySlotMetadata& metadata,
    const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
    std::uint8_t* output,
    const std::size_t output_capacity) const {
    if (backup_auth_key == nullptr || output == nullptr ||
        metadata.generation == 0 || !valid_slot(metadata.slot) ||
        !valid_parameters(metadata.envelope) ||
        all_zero(metadata.image_sha256.data(), metadata.image_sha256.size()) ||
        all_zero(metadata.wrapper_sha256.data(),
                 metadata.wrapper_sha256.size())) {
        return ESP_ERR_INVALID_ARG;
    }
    if (output_capacity < kRecoveryLogicalBlockSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::memset(output, 0, kRecoveryLogicalBlockSize);
    std::copy(kHeaderMagic.begin(), kHeaderMagic.end(), output);
    put_u16(output + header_offset::kVersion, kRecoveryFormatVersion);
    put_u16(output + header_offset::kHeaderSize, kRecoveryLogicalBlockSize);
    put_u64(output + header_offset::kGeneration, metadata.generation);
    output[header_offset::kSlot] = static_cast<std::uint8_t>(metadata.slot);
    output[header_offset::kState] = kPreparedState;
    put_u16(output + header_offset::kKdfIdentifier,
            metadata.envelope.kdf_identifier);
    put_u16(output + header_offset::kKdfVersion,
            metadata.envelope.kdf_version);
    put_u16(output + header_offset::kManifestVersion,
            kRecoveryManifestVersion);
    put_u32(output + header_offset::kImageLength, kRecoveryImageSize);
    put_u16(output + header_offset::kWrapperLength, kRecoveryWrapperSize);
    put_u32(output + header_offset::kLogicalBlockSize,
            kRecoveryLogicalBlockSize);
    put_u32(output + header_offset::kSlotSize, kRecoverySlotSize);
    put_u32(output + header_offset::kImageOffset,
            kRecoveryImageBlockOffset * kRecoveryLogicalBlockSize);
    put_u32(output + header_offset::kWrapperOffset,
            kRecoveryWrapperByteOffset);
    put_u32(output + header_offset::kReservedLength, kRecoveryReservedSize);
    put_u32(output + header_offset::kCommitOffset,
            kRecoveryCommitBlockOffset * kRecoveryLogicalBlockSize);
    std::copy(metadata.envelope.vault_id.begin(),
              metadata.envelope.vault_id.end(),
              output + header_offset::kVaultId);
    std::copy(metadata.envelope.password_salt.begin(),
              metadata.envelope.password_salt.end(),
              output + header_offset::kPasswordSalt);
    put_u32(output + header_offset::kPbkdf2Iterations,
            metadata.envelope.pbkdf2_iterations);
    std::copy(metadata.envelope.recovery_mix_salt.begin(),
              metadata.envelope.recovery_mix_salt.end(),
              output + header_offset::kRecoveryMixSalt);
    std::copy(metadata.envelope.recovery_nonce.begin(),
              metadata.envelope.recovery_nonce.end(),
              output + header_offset::kRecoveryNonce);
    std::copy(metadata.image_sha256.begin(), metadata.image_sha256.end(),
              output + header_offset::kImageHash);
    std::copy(metadata.wrapper_sha256.begin(), metadata.wrapper_sha256.end(),
              output + header_offset::kWrapperHash);

    std::array<std::uint8_t, kManifestSize> manifest{};
    encode_manifest(metadata, manifest);
    esp_err_t result = crypto_.hmac_sha256(
        backup_auth_key, vault::crypto::kSha256Size, manifest.data(),
        manifest.size(), output + header_offset::kManifestHmac);
    if (result == ESP_OK) {
        put_u32(output + kHeaderCrcOffset,
                crc32_iso_hdlc(output, kHeaderCrcOffset));
    }
    vault::crypto::CryptoService::secure_zero(manifest.data(), manifest.size());
    return result;
}

/**
 * @details Ejecuta primero la inspeccion estructural y despues valida el HMAC
 * del manifiesto antes de entregar metadatos autenticados.
 */
esp_err_t RecoveryBackupFormat::validate_prepared_header(
    const std::uint8_t* input,
    const std::size_t input_size,
    const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
    RecoverySlotMetadata& metadata) const {
    metadata = {};
    if (input == nullptr || backup_auth_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    RecoverySlotMetadata decoded{};
    esp_err_t result = inspect_prepared_header(input, input_size, decoded);
    if (result != ESP_OK) {
        return result;
    }

    std::array<std::uint8_t, kManifestSize> manifest{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> expected_hmac{};
    encode_manifest(decoded, manifest);
    result = crypto_.hmac_sha256(
        backup_auth_key, vault::crypto::kSha256Size, manifest.data(),
        manifest.size(), expected_hmac.data());
    const bool authentic =
        result == ESP_OK && vault::crypto::CryptoService::constant_time_equal(
                                expected_hmac.data(),
                                input + header_offset::kManifestHmac,
                                expected_hmac.size());
    vault::crypto::CryptoService::secure_zero(manifest.data(), manifest.size());
    vault::crypto::CryptoService::secure_zero(expected_hmac.data(),
                                               expected_hmac.size());
    if (!authentic) {
        return result == ESP_OK ? ESP_ERR_INVALID_CRC : result;
    }
    metadata = decoded;
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::inspect_prepared_header(
    const std::uint8_t* input,
    const std::size_t input_size,
    RecoverySlotMetadata& metadata) const {
    metadata = {};
    if (input == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (input_size != kRecoveryLogicalBlockSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!std::equal(kHeaderMagic.begin(), kHeaderMagic.end(), input) ||
        get_u16(input + header_offset::kVersion) != kRecoveryFormatVersion ||
        get_u16(input + header_offset::kHeaderSize) !=
            kRecoveryLogicalBlockSize ||
        input[header_offset::kState] != kPreparedState ||
        get_u16(input + header_offset::kManifestVersion) !=
            kRecoveryManifestVersion ||
        get_u32(input + header_offset::kImageLength) != kRecoveryImageSize ||
        get_u16(input + header_offset::kWrapperLength) !=
            kRecoveryWrapperSize ||
        !all_zero(input + header_offset::kWrapperLength + sizeof(std::uint16_t),
                  2) ||
        get_u32(input + header_offset::kLogicalBlockSize) !=
            kRecoveryLogicalBlockSize ||
        get_u32(input + header_offset::kSlotSize) != kRecoverySlotSize ||
        get_u32(input + header_offset::kImageOffset) !=
            kRecoveryImageBlockOffset * kRecoveryLogicalBlockSize ||
        get_u32(input + header_offset::kWrapperOffset) !=
            kRecoveryWrapperByteOffset ||
        get_u32(input + header_offset::kReservedLength) !=
            kRecoveryReservedSize ||
        get_u32(input + header_offset::kCommitOffset) !=
            kRecoveryCommitBlockOffset * kRecoveryLogicalBlockSize ||
        get_u32(input + kHeaderCrcOffset) !=
            crc32_iso_hdlc(input, kHeaderCrcOffset) ||
        !all_zero(input + kHeaderReservedOffset,
                  kRecoveryLogicalBlockSize - kHeaderReservedOffset)) {
        return ESP_ERR_INVALID_CRC;
    }

    RecoverySlotMetadata decoded{};
    decode_metadata(input, decoded);
    if (decoded.generation == 0 || !valid_slot(decoded.slot) ||
        !valid_parameters(decoded.envelope) ||
        all_zero(decoded.image_sha256.data(), decoded.image_sha256.size()) ||
        all_zero(decoded.wrapper_sha256.data(),
                 decoded.wrapper_sha256.size())) {
        return ESP_ERR_INVALID_CRC;
    }
    metadata = decoded;
    return ESP_OK;
}

esp_err_t RecoveryBackupFormat::verify_payloads(
    const RecoverySlotMetadata& metadata,
    const std::uint8_t* image,
    const std::size_t image_size,
    const std::uint8_t* wrapper,
    const std::size_t wrapper_size) const {
    if (image == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_size != kRecoveryImageSize ||
        wrapper_size != kRecoveryWrapperSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::array<std::uint8_t, vault::crypto::kSha256Size> image_hash{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> wrapper_hash{};
    esp_err_t result = crypto_.sha256(image, image_size, image_hash.data());
    if (result == ESP_OK) {
        result = crypto_.sha256(wrapper, wrapper_size, wrapper_hash.data());
    }
    if (result == ESP_OK &&
        (!vault::crypto::CryptoService::constant_time_equal(
             image_hash.data(), metadata.image_sha256.data(),
             image_hash.size()) ||
         !vault::crypto::CryptoService::constant_time_equal(
             wrapper_hash.data(), metadata.wrapper_sha256.data(),
             wrapper_hash.size()))) {
        result = ESP_ERR_INVALID_CRC;
    }
    vault::crypto::CryptoService::secure_zero(image_hash.data(),
                                               image_hash.size());
    vault::crypto::CryptoService::secure_zero(wrapper_hash.data(),
                                               wrapper_hash.size());
    return result;
}

esp_err_t RecoveryBackupFormat::encode_commit(
    const RecoverySlotMetadata& metadata,
    const std::uint8_t* prepared_header,
    const std::size_t prepared_header_size,
    std::uint8_t* output,
    const std::size_t output_capacity) const {
    if (prepared_header == nullptr || output == nullptr ||
        metadata.generation == 0 || !valid_slot(metadata.slot)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (prepared_header_size != kRecoveryLogicalBlockSize ||
        output_capacity < kRecoveryCommitSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::array<std::uint8_t, vault::crypto::kSha256Size> header_hash{};
    esp_err_t result = crypto_.sha256(prepared_header, prepared_header_size,
                                      header_hash.data());
    if (result == ESP_OK) {
        std::memset(output, 0, kRecoveryCommitSize);
        std::copy(kCommitMagic.begin(), kCommitMagic.end(), output);
        put_u16(output + 4, kRecoveryFormatVersion);
        put_u16(output + 6, kRecoveryCommitSize);
        put_u64(output + 8, metadata.generation);
        put_u64(output + 16, metadata.generation ^ UINT64_MAX);
        output[24] = static_cast<std::uint8_t>(metadata.slot);
        std::copy(header_hash.begin(), header_hash.end(), output + 32);
        std::copy(metadata.image_sha256.begin(), metadata.image_sha256.end(),
                  output + 64);
        put_u32(output + kCommitCrcOffset,
                crc32_iso_hdlc(output, kCommitCrcOffset));
    }
    vault::crypto::CryptoService::secure_zero(header_hash.data(),
                                               header_hash.size());
    return result;
}

esp_err_t RecoveryBackupFormat::validate_commit(
    const std::uint8_t* input,
    const std::size_t input_size,
    const RecoverySlotMetadata& metadata,
    const std::uint8_t* prepared_header,
    const std::size_t prepared_header_size) const {
    if (input == nullptr || prepared_header == nullptr ||
        metadata.generation == 0 || !valid_slot(metadata.slot)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (input_size != kRecoveryCommitSize ||
        prepared_header_size != kRecoveryLogicalBlockSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::array<std::uint8_t, vault::crypto::kSha256Size> header_hash{};
    esp_err_t result = crypto_.sha256(prepared_header, prepared_header_size,
                                      header_hash.data());
    if (result == ESP_OK &&
        (!std::equal(kCommitMagic.begin(), kCommitMagic.end(), input) ||
         get_u16(input + 4) != kRecoveryFormatVersion ||
         get_u16(input + 6) != kRecoveryCommitSize ||
         get_u64(input + 8) != metadata.generation ||
         get_u64(input + 16) != (metadata.generation ^ UINT64_MAX) ||
         input[24] != static_cast<std::uint8_t>(metadata.slot) ||
         !all_zero(input + 25, 7) ||
         !vault::crypto::CryptoService::constant_time_equal(
             input + 32, header_hash.data(), header_hash.size()) ||
         !vault::crypto::CryptoService::constant_time_equal(
             input + 64, metadata.image_sha256.data(),
             metadata.image_sha256.size()) ||
         get_u32(input + kCommitCrcOffset) !=
             crc32_iso_hdlc(input, kCommitCrcOffset) ||
         !all_zero(input + kCommitReservedOffset,
                   kRecoveryCommitSize - kCommitReservedOffset))) {
        result = ESP_ERR_INVALID_CRC;
    }
    vault::crypto::CryptoService::secure_zero(header_hash.data(),
                                               header_hash.size());
    return result;
}

}  // namespace vault::backup
