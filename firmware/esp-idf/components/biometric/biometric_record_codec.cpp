/**
 * @file biometric_record_codec.cpp
 * @brief Serializacion y autenticacion del formato de plantilla FPT2.
 */
#include "vault/biometric/biometric_record_codec.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace vault::biometric {
namespace {

constexpr std::array<std::uint8_t, 4> kRecordMagic{'F', 'P', 'T', '2'};
constexpr std::array<std::uint8_t, 4> kCommitMagic{'C', 'M', 'T', '2'};
constexpr std::uint32_t kCrc32Polynomial = 0xEDB88320U;
constexpr std::uint32_t kCrc32Initial = 0xFFFFFFFFU;
constexpr std::uint32_t kCrc32FinalXor = 0xFFFFFFFFU;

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

std::uint32_t crc32_iso_hdlc(const std::uint8_t* input,
                             const std::size_t input_size) {
    std::uint32_t crc = kCrc32Initial;
    for (std::size_t offset = 0; offset < input_size; ++offset) {
        crc ^= input[offset];
        for (std::size_t bit = 0; bit < 8; ++bit) {
            const std::uint32_t mask =
                0U - static_cast<std::uint32_t>(crc & 1U);
            crc = (crc >> 1U) ^ (kCrc32Polynomial & mask);
        }
    }
    return crc ^ kCrc32FinalXor;
}

template <std::size_t Size>
bool all_zero(const std::array<std::uint8_t, Size>& value) {
    return std::all_of(value.begin(), value.end(), [](const std::uint8_t byte) {
        return byte == 0;
    });
}

bool valid_role(const TemplateRole role) {
    return role == TemplateRole::Primary || role == TemplateRole::Backup;
}

bool valid_sensor_profile(const SensorProfile& profile) {
    return profile.packet_length_code <= 3U && profile.baud_factor >= 1U &&
           profile.baud_factor <= 12U;
}

void encode_sensor_profile(const SensorProfile& profile, std::uint8_t* output) {
    put_u16(output, profile.system_id);
    put_u16(output + 2, profile.capacity);
    put_u16(output + 4, profile.security_level);
    output[6] = profile.packet_length_code;
    output[7] = profile.baud_factor;
}

SensorProfile decode_sensor_profile(const std::uint8_t* input) {
    SensorProfile profile{};
    profile.system_id = get_u16(input);
    profile.capacity = get_u16(input + 2);
    profile.security_level = get_u16(input + 4);
    profile.packet_length_code = input[6];
    profile.baud_factor = input[7];
    return profile;
}

esp_err_t validate_metadata_for_seal(const RecordMetadata& metadata) {
    if (metadata.generation == 0 || !valid_role(metadata.role) ||
        all_zero(metadata.template_id) || all_zero(metadata.nonce) ||
        !valid_sensor_profile(metadata.sensor_profile)) {
        return ESP_ERR_INVALID_ARG;
    }
    return ESP_OK;
}

}  // namespace

BiometricRecordCodec::BiometricRecordCodec(
    vault::crypto::CryptoService& crypto)
    : crypto_(crypto) {}

/**
 * @details Comprueba dimensiones, constantes versionadas, CRC y reserva. Los
 * metadatos obtenidos siguen sin autenticar hasta validar GCM y el commit.
 */
esp_err_t BiometricRecordCodec::inspect_header(
    const std::uint8_t* record,
    const std::size_t record_size,
    RecordMetadata& metadata) const {
    metadata = {};
    if (record == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (record_size != kRecordSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!std::equal(kRecordMagic.begin(), kRecordMagic.end(), record)) {
        return ESP_ERR_INVALID_CRC;
    }
    if (get_u16(record + record_offset::kVersion) != kFormatVersion) {
        return ESP_ERR_INVALID_VERSION;
    }
    if (get_u32(record + record_offset::kHeaderCrc32) !=
        crc32_iso_hdlc(record, kAuthenticatedHeaderSize)) {
        return ESP_ERR_INVALID_CRC;
    }
    if (get_u16(record + record_offset::kHeaderSize) != kHeaderSize ||
        get_u32(record + record_offset::kGeneration) == 0 ||
        get_u16(record + record_offset::kTemplateLength) != kTemplateSize ||
        record[record_offset::kFrameCount] != kFrameCount ||
        record[record_offset::kFrameSize] != kFrameSize ||
        get_u16(record + record_offset::kCiphertextLength) !=
            kCiphertextAndTagSize) {
        return ESP_ERR_INVALID_CRC;
    }

    RecordMetadata decoded{};
    decoded.generation = get_u32(record + record_offset::kGeneration);
    decoded.role = static_cast<TemplateRole>(record[record_offset::kTemplateRole]);
    std::copy_n(record + record_offset::kTemplateId,
                decoded.template_id.size(),
                decoded.template_id.begin());
    std::copy_n(record + record_offset::kNonce,
                decoded.nonce.size(),
                decoded.nonce.begin());
    decoded.sensor_profile =
        decode_sensor_profile(record + record_offset::kSensorProfile);

    const bool reserved_is_zero =
        std::all_of(record + record_offset::kReserved,
                    record + record_offset::kReserved + sizeof(std::uint32_t),
                    [](const std::uint8_t byte) { return byte == 0; });
    if (!valid_role(decoded.role) || all_zero(decoded.template_id) ||
        all_zero(decoded.nonce) ||
        !valid_sensor_profile(decoded.sensor_profile) || !reserved_is_zero) {
        return ESP_ERR_INVALID_CRC;
    }
    if (record[record_offset::kAlgorithm] != kAes256GcmAlgorithm) {
        return ESP_ERR_NOT_SUPPORTED;
    }

    metadata = decoded;
    return ESP_OK;
}

/**
 * @details Serializa los metadatos como AAD, cifra exactamente una plantilla y
 * anexa la etiqueta GCM. No genera ni publica el commit del slot.
 */
esp_err_t BiometricRecordCodec::seal(
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const RecordMetadata& metadata,
    const std::uint8_t* plaintext,
    const std::size_t plaintext_size,
    std::uint8_t* record,
    const std::size_t record_capacity,
    std::size_t& record_size) const {
    record_size = 0;
    if (key == nullptr || plaintext == nullptr || record == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (plaintext_size != kTemplateSize || record_capacity < kRecordSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    const esp_err_t metadata_result = validate_metadata_for_seal(metadata);
    if (metadata_result != ESP_OK) {
        return metadata_result;
    }

    std::memset(record, 0, kRecordSize);
    std::copy(kRecordMagic.begin(), kRecordMagic.end(),
              record + record_offset::kMagic);
    put_u16(record + record_offset::kVersion, kFormatVersion);
    put_u16(record + record_offset::kHeaderSize,
            static_cast<std::uint16_t>(kHeaderSize));
    put_u32(record + record_offset::kGeneration, metadata.generation);
    put_u16(record + record_offset::kTemplateLength,
            static_cast<std::uint16_t>(kTemplateSize));
    record[record_offset::kFrameCount] = static_cast<std::uint8_t>(kFrameCount);
    record[record_offset::kFrameSize] = static_cast<std::uint8_t>(kFrameSize);
    put_u16(record + record_offset::kCiphertextLength,
            static_cast<std::uint16_t>(kCiphertextAndTagSize));
    record[record_offset::kAlgorithm] = kAes256GcmAlgorithm;
    record[record_offset::kTemplateRole] =
        static_cast<std::uint8_t>(metadata.role);
    std::copy(metadata.template_id.begin(), metadata.template_id.end(),
              record + record_offset::kTemplateId);
    std::copy(metadata.nonce.begin(), metadata.nonce.end(),
              record + record_offset::kNonce);
    encode_sensor_profile(metadata.sensor_profile,
                          record + record_offset::kSensorProfile);
    put_u32(record + record_offset::kHeaderCrc32,
            crc32_iso_hdlc(record, kAuthenticatedHeaderSize));

    std::size_t encrypted_size = 0;
    const esp_err_t result = crypto_.aes256_gcm_encrypt(
        key,
        metadata.nonce.data(),
        record,
        kAuthenticatedHeaderSize,
        plaintext,
        plaintext_size,
        record + record_offset::kCiphertextAndTag,
        kCiphertextAndTagSize,
        encrypted_size);
    if (result != ESP_OK || encrypted_size != kCiphertextAndTagSize) {
        vault::crypto::CryptoService::secure_zero(record, kRecordSize);
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }

    record_size = kRecordSize;
    return ESP_OK;
}

/**
 * @details Valida primero cabecera y commit, despues autentica y descifra la
 * carga. Ante error deja en cero el tamano de salida.
 */
esp_err_t BiometricRecordCodec::open(
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const std::uint8_t* record,
    const std::size_t record_size,
    const std::uint8_t* commit,
    const std::size_t commit_size,
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    RecordMetadata* metadata) const {
    plaintext_size = 0;
    if (metadata != nullptr) {
        *metadata = {};
    }
    if (key == nullptr || record == nullptr || commit == nullptr ||
        plaintext == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (record_size != kRecordSize || commit_size != kCommitSize ||
        plaintext_capacity < kTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);
    RecordMetadata decoded{};
    esp_err_t result = inspect_header(record, record_size, decoded);
    if (result == ESP_OK) {
        result = validate_commit(commit, commit_size, decoded.generation);
    }
    if (result == ESP_OK) {
        result = decrypt_payload(key,
                                 record,
                                 decoded,
                                 plaintext,
                                 plaintext_capacity,
                                 plaintext_size);
    }
    if (result != ESP_OK) {
        plaintext_size = 0;
        vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);
        return result;
    }

    if (metadata != nullptr) {
        *metadata = decoded;
    }
    return ESP_OK;
}

esp_err_t BiometricRecordCodec::open_prepared(
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const std::uint8_t* record,
    const std::size_t record_size,
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    RecordMetadata* metadata) const {
    plaintext_size = 0;
    if (metadata != nullptr) {
        *metadata = {};
    }
    if (key == nullptr || record == nullptr || plaintext == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (record_size != kRecordSize || plaintext_capacity < kTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);
    RecordMetadata decoded{};
    esp_err_t result = inspect_header(record, record_size, decoded);
    if (result == ESP_OK) {
        result = decrypt_payload(key,
                                 record,
                                 decoded,
                                 plaintext,
                                 plaintext_capacity,
                                 plaintext_size);
    }
    if (result != ESP_OK) {
        plaintext_size = 0;
        vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);
        return result;
    }

    if (metadata != nullptr) {
        *metadata = decoded;
    }
    return ESP_OK;
}

esp_err_t BiometricRecordCodec::decrypt_payload(
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const std::uint8_t* record,
    const RecordMetadata& decoded,
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size) const {
    esp_err_t result = crypto_.aes256_gcm_decrypt(
        key,
        decoded.nonce.data(),
        record,
        kAuthenticatedHeaderSize,
        record + record_offset::kCiphertextAndTag,
        kCiphertextAndTagSize,
        plaintext,
        plaintext_capacity,
        plaintext_size);
    if (result == ESP_OK && plaintext_size != kTemplateSize) {
        result = ESP_ERR_INVALID_SIZE;
    }
    return result;
}

esp_err_t BiometricRecordCodec::encode_commit(
    const std::uint32_t generation,
    std::uint8_t* commit,
    const std::size_t commit_capacity,
    std::size_t& commit_size) {
    commit_size = 0;
    if (commit == nullptr || generation == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (commit_capacity < kCommitSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    std::memset(commit, 0, kCommitSize);
    std::copy(kCommitMagic.begin(), kCommitMagic.end(),
              commit + commit_offset::kMagic);
    put_u32(commit + commit_offset::kGeneration, generation);
    put_u32(commit + commit_offset::kGenerationComplement,
            generation ^ UINT32_MAX);
    put_u32(commit + commit_offset::kCrc32,
            crc32_iso_hdlc(commit, commit_offset::kCrc32));
    commit_size = kCommitSize;
    return ESP_OK;
}

esp_err_t BiometricRecordCodec::validate_commit(
    const std::uint8_t* commit,
    const std::size_t commit_size,
    const std::uint32_t expected_generation) {
    if (commit == nullptr || expected_generation == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (commit_size != kCommitSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!std::equal(kCommitMagic.begin(), kCommitMagic.end(), commit)) {
        return ESP_ERR_INVALID_CRC;
    }
    const std::uint32_t generation =
        get_u32(commit + commit_offset::kGeneration);
    const std::uint32_t complement =
        get_u32(commit + commit_offset::kGenerationComplement);
    if (generation == 0 || generation != expected_generation ||
        complement != (generation ^ UINT32_MAX) ||
        get_u32(commit + commit_offset::kCrc32) !=
            crc32_iso_hdlc(commit, commit_offset::kCrc32)) {
        return ESP_ERR_INVALID_CRC;
    }
    return ESP_OK;
}

}  // namespace vault::biometric
