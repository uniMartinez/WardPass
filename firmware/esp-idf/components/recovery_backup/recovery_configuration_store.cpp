/**
 * @file recovery_configuration_store.cpp
 * @brief Persistencia autenticada de la configuracion de recuperacion en NVS.
 */
#include "vault/backup/recovery_configuration_store.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "nvs.h"

namespace vault::backup {
namespace {

constexpr char kNamespace[] = "vault_recovery";
constexpr char kRecordKey[] = "config_v1";
constexpr std::array<std::uint8_t, 4> kMagic{'G', 'V', 'R', 'C'};
constexpr std::uint16_t kVersion = 1;
constexpr std::size_t kAuthenticatedPrefixSize = 128;
constexpr std::size_t kHmacOffset = 128;

namespace record_offset {
constexpr std::size_t kMagic = 0;
constexpr std::size_t kVersion = 4;
constexpr std::size_t kSize = 6;
constexpr std::size_t kReserved = 8;
constexpr std::size_t kVaultId = 12;
constexpr std::size_t kKdfIdentifier = 28;
constexpr std::size_t kKdfVersion = 30;
constexpr std::size_t kPasswordSalt = 32;
constexpr std::size_t kPbkdf2Iterations = 48;
constexpr std::size_t kRecoveryMixSalt = 52;
constexpr std::size_t kRecoveryNonce = 68;
constexpr std::size_t kWrapper = 80;
}  // namespace record_offset

void put_u16(std::uint8_t* output, const std::uint16_t value) {
    output[0] = static_cast<std::uint8_t>(value);
    output[1] = static_cast<std::uint8_t>(value >> 8U);
}

void put_u32(std::uint8_t* output, const std::uint32_t value) {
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

bool all_zero(const std::uint8_t* input, const std::size_t input_size) {
    return std::all_of(input, input + input_size,
                       [](const std::uint8_t value) { return value == 0; });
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

}  // namespace

RecoveryConfigurationStore::RecoveryConfigurationStore(
    vault::crypto::CryptoService& crypto,
    RecoveryBackupFormat& format)
    : crypto_(crypto), format_(format) {}

esp_err_t RecoveryConfigurationStore::record_exists(bool& exists) const {
    exists = false;
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (result != ESP_OK) {
        return result;
    }

    std::size_t size = 0;
    result = nvs_get_blob(handle, kRecordKey, nullptr, &size);
    nvs_close(handle);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (result != ESP_OK) {
        return result;
    }
    if (size != kSerializedRecordSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    exists = true;
    return ESP_OK;
}

esp_err_t RecoveryConfigurationStore::encode_authenticated_record(
    const RecoveryEnvelopeParameters& parameters,
    const std::uint8_t wrapper[kRecoveryWrapperSize],
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    std::array<std::uint8_t, kSerializedRecordSize>& output) const {
    if (wrapper == nullptr || vault_key == nullptr ||
        !valid_parameters(parameters)) {
        return ESP_ERR_INVALID_ARG;
    }

    output.fill(0);
    std::copy(kMagic.begin(), kMagic.end(),
              output.begin() + record_offset::kMagic);
    put_u16(output.data() + record_offset::kVersion, kVersion);
    put_u16(output.data() + record_offset::kSize, kSerializedRecordSize);
    std::copy(parameters.vault_id.begin(), parameters.vault_id.end(),
              output.begin() + record_offset::kVaultId);
    put_u16(output.data() + record_offset::kKdfIdentifier,
            parameters.kdf_identifier);
    put_u16(output.data() + record_offset::kKdfVersion,
            parameters.kdf_version);
    std::copy(parameters.password_salt.begin(), parameters.password_salt.end(),
              output.begin() + record_offset::kPasswordSalt);
    put_u32(output.data() + record_offset::kPbkdf2Iterations,
            parameters.pbkdf2_iterations);
    std::copy(parameters.recovery_mix_salt.begin(),
              parameters.recovery_mix_salt.end(),
              output.begin() + record_offset::kRecoveryMixSalt);
    std::copy(parameters.recovery_nonce.begin(),
              parameters.recovery_nonce.end(),
              output.begin() + record_offset::kRecoveryNonce);
    std::copy_n(wrapper, kRecoveryWrapperSize,
                output.begin() + record_offset::kWrapper);

    std::array<std::uint8_t, vault::crypto::kSha256Size> auth_key{};
    esp_err_t result =
        format_.derive_backup_auth_key(vault_key, auth_key.data());
    if (result == ESP_OK) {
        result = crypto_.hmac_sha256(
            auth_key.data(), auth_key.size(), output.data(),
            kAuthenticatedPrefixSize, output.data() + kHmacOffset);
    }
    vault::crypto::CryptoService::secure_zero(auth_key.data(), auth_key.size());
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(output.data(), output.size());
    }
    return result;
}

esp_err_t RecoveryConfigurationStore::decode_authenticated_record(
    const std::array<std::uint8_t, kSerializedRecordSize>& input,
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    RecoveryEnvelopeParameters& parameters,
    std::uint8_t wrapper[kRecoveryWrapperSize]) const {
    if (vault_key == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!std::equal(kMagic.begin(), kMagic.end(),
                    input.begin() + record_offset::kMagic) ||
        get_u16(input.data() + record_offset::kVersion) != kVersion ||
        get_u16(input.data() + record_offset::kSize) != kSerializedRecordSize ||
        !all_zero(input.data() + record_offset::kReserved,
                  record_offset::kVaultId - record_offset::kReserved)) {
        return ESP_ERR_INVALID_CRC;
    }

    std::array<std::uint8_t, vault::crypto::kSha256Size> auth_key{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> expected_hmac{};
    esp_err_t result =
        format_.derive_backup_auth_key(vault_key, auth_key.data());
    if (result == ESP_OK) {
        result = crypto_.hmac_sha256(auth_key.data(), auth_key.size(),
                                     input.data(), kAuthenticatedPrefixSize,
                                     expected_hmac.data());
    }
    const bool authentic =
        result == ESP_OK && vault::crypto::CryptoService::constant_time_equal(
                                expected_hmac.data(), input.data() + kHmacOffset,
                                expected_hmac.size());
    vault::crypto::CryptoService::secure_zero(auth_key.data(), auth_key.size());
    vault::crypto::CryptoService::secure_zero(expected_hmac.data(),
                                               expected_hmac.size());
    if (!authentic) {
        return result == ESP_OK ? ESP_ERR_INVALID_CRC : result;
    }

    RecoveryEnvelopeParameters decoded{};
    std::copy_n(input.begin() + record_offset::kVaultId,
                decoded.vault_id.size(), decoded.vault_id.begin());
    decoded.kdf_identifier =
        get_u16(input.data() + record_offset::kKdfIdentifier);
    decoded.kdf_version =
        get_u16(input.data() + record_offset::kKdfVersion);
    std::copy_n(input.begin() + record_offset::kPasswordSalt,
                decoded.password_salt.size(), decoded.password_salt.begin());
    decoded.pbkdf2_iterations =
        get_u32(input.data() + record_offset::kPbkdf2Iterations);
    std::copy_n(input.begin() + record_offset::kRecoveryMixSalt,
                decoded.recovery_mix_salt.size(),
                decoded.recovery_mix_salt.begin());
    std::copy_n(input.begin() + record_offset::kRecoveryNonce,
                decoded.recovery_nonce.size(),
                decoded.recovery_nonce.begin());
    if (!valid_parameters(decoded)) {
        return ESP_ERR_INVALID_CRC;
    }

    parameters = decoded;
    std::copy_n(input.begin() + record_offset::kWrapper,
                kRecoveryWrapperSize, wrapper);
    return ESP_OK;
}

/**
 * @details Codifica el registro completo, lo guarda con nvs_set_blob y publica
 * el cambio mediante nvs_commit antes de limpiar el buffer temporal.
 */
esp_err_t RecoveryConfigurationStore::save(
    const RecoveryEnvelopeParameters& parameters,
    const std::uint8_t wrapper[kRecoveryWrapperSize],
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) const {
    std::array<std::uint8_t, kSerializedRecordSize> record{};
    esp_err_t result =
        encode_authenticated_record(parameters, wrapper, vault_key, record);
    if (result != ESP_OK) {
        return result;
    }

    nvs_handle_t handle{};
    result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_blob(handle, kRecordKey, record.data(), record.size());
    }
    if (result == ESP_OK) {
        result = nvs_commit(handle);
    }
    if (handle != 0) {
        nvs_close(handle);
    }

    RecoveryEnvelopeParameters verified_parameters{};
    std::array<std::uint8_t, kRecoveryWrapperSize> verified_wrapper{};
    if (result == ESP_OK) {
        result = load(vault_key, verified_parameters, verified_wrapper.data());
    }
    const bool parameters_match =
        parameters.vault_id == verified_parameters.vault_id &&
        parameters.kdf_identifier == verified_parameters.kdf_identifier &&
        parameters.kdf_version == verified_parameters.kdf_version &&
        parameters.password_salt == verified_parameters.password_salt &&
        parameters.pbkdf2_iterations ==
            verified_parameters.pbkdf2_iterations &&
        parameters.recovery_mix_salt ==
            verified_parameters.recovery_mix_salt &&
        parameters.recovery_nonce == verified_parameters.recovery_nonce;
    if (result == ESP_OK &&
        (!parameters_match ||
         !vault::crypto::CryptoService::constant_time_equal(
             wrapper, verified_wrapper.data(), verified_wrapper.size()))) {
        result = ESP_ERR_INVALID_CRC;
    }

    vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    vault::crypto::CryptoService::secure_zero(verified_wrapper.data(),
                                               verified_wrapper.size());
    return result;
}

/**
 * @details Lee el blob con tamano exacto y autentica version, campos y etiqueta
 * antes de copiar la configuracion al resultado del llamador.
 */
esp_err_t RecoveryConfigurationStore::load(
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    RecoveryEnvelopeParameters& parameters,
    std::uint8_t wrapper[kRecoveryWrapperSize]) const {
    if (vault_key == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::array<std::uint8_t, kSerializedRecordSize> record{};
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result != ESP_OK) {
        return result;
    }
    std::size_t size = record.size();
    result = nvs_get_blob(handle, kRecordKey, record.data(), &size);
    nvs_close(handle);
    if (result == ESP_OK && size != record.size()) {
        result = ESP_ERR_INVALID_SIZE;
    }
    if (result == ESP_OK) {
        result = decode_authenticated_record(record, vault_key, parameters,
                                             wrapper);
    }
    vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    if (result != ESP_OK) {
        parameters = {};
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
    }
    return result;
}

static_assert(RecoveryConfigurationStore::kSerializedRecordSize == 160);
static_assert(record_offset::kWrapper + kRecoveryWrapperSize ==
              kAuthenticatedPrefixSize);
static_assert(kHmacOffset + vault::crypto::kSha256Size ==
              RecoveryConfigurationStore::kSerializedRecordSize);

}  // namespace vault::backup
