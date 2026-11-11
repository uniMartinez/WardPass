/**
 * @file biometric_record_codec.hpp
 * @brief Contrato binario FPT2 y codec AES-256-GCM.
 * @ingroup biometric
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/crypto/crypto_service.hpp"

namespace vault::biometric {

/** @name Dimensiones del formato FPT2
 *  Valores fijados por el contrato binario versionado.
 *  @{ */
inline constexpr std::uint16_t kFormatVersion = 2;
inline constexpr std::uint8_t kAes256GcmAlgorithm = 0x01;
inline constexpr std::size_t kHeaderSize = 64;
inline constexpr std::size_t kAuthenticatedHeaderSize = 56;
inline constexpr std::size_t kTemplateSize = 1536;
inline constexpr std::size_t kFrameCount = 12;
inline constexpr std::size_t kFrameSize = 128;
inline constexpr std::size_t kCiphertextAndTagSize = kTemplateSize +
                                                     vault::crypto::kGcmTagSize;
inline constexpr std::size_t kRecordSize = kHeaderSize + kCiphertextAndTagSize;
inline constexpr std::size_t kCommitSize = 16;
inline constexpr std::size_t kTemplateIdSize = 16;
inline constexpr std::size_t kSensorProfileSize = 8;
/** @} */

namespace record_offset {
inline constexpr std::size_t kMagic = 0x000;
inline constexpr std::size_t kVersion = 0x004;
inline constexpr std::size_t kHeaderSize = 0x006;
inline constexpr std::size_t kGeneration = 0x008;
inline constexpr std::size_t kTemplateLength = 0x00C;
inline constexpr std::size_t kFrameCount = 0x00E;
inline constexpr std::size_t kFrameSize = 0x00F;
inline constexpr std::size_t kCiphertextLength = 0x010;
inline constexpr std::size_t kAlgorithm = 0x012;
inline constexpr std::size_t kTemplateRole = 0x013;
inline constexpr std::size_t kTemplateId = 0x014;
inline constexpr std::size_t kNonce = 0x024;
inline constexpr std::size_t kSensorProfile = 0x030;
inline constexpr std::size_t kHeaderCrc32 = 0x038;
inline constexpr std::size_t kReserved = 0x03C;
inline constexpr std::size_t kCiphertextAndTag = 0x040;
}  // namespace record_offset

namespace commit_offset {
inline constexpr std::size_t kMagic = 0x00;
inline constexpr std::size_t kGeneration = 0x04;
inline constexpr std::size_t kGenerationComplement = 0x08;
inline constexpr std::size_t kCrc32 = 0x0C;
}  // namespace commit_offset

/** @brief Rol logico independiente de una plantilla cifrada. */
enum class TemplateRole : std::uint8_t {
    Primary = 0x01,
    Backup = 0x02,
};

/** @brief Parametros FPM10A autenticados junto con la plantilla. */
struct SensorProfile {
    std::uint16_t system_id{};
    std::uint16_t capacity{};
    std::uint16_t security_level{};
    std::uint8_t packet_length_code{};
    std::uint8_t baud_factor{};
};

/**
 * @brief Metadatos autenticados de un registro FPT2.
 * @invariant La generacion crece dentro de un unico par A/B y `template_id`
 * permanece estable hasta un reemplazo explicito.
 */
struct RecordMetadata {
    std::uint32_t generation{};
    TemplateRole role{TemplateRole::Primary};
    std::array<std::uint8_t, kTemplateIdSize> template_id{};
    std::array<std::uint8_t, vault::crypto::kGcmNonceSize> nonce{};
    SensorProfile sensor_profile{};
};

/**
 * @brief Codifica y valida registros FPT2 sin acceder a la particion Flash.
 *
 * El CRC detecta errores estructurales; la autenticidad procede de GCM y del
 * commit asociado. inspect_header() no autentica el contenido.
 */
class BiometricRecordCodec final {
public:
    explicit BiometricRecordCodec(vault::crypto::CryptoService& crypto);

    /**
     * @brief Valida estructura y extrae metadatos no autenticados.
     * @warning El resultado no autoriza el uso de la plantilla.
     */
    [[nodiscard]] esp_err_t inspect_header(const std::uint8_t* record,
                                           std::size_t record_size,
                                           RecordMetadata& metadata) const;

    /**
     * @brief Construye un registro FPT2 cifrado y autenticado.
     * @param key K_bio de 32 bytes.
     * @param metadata Metadatos que formaran el AAD.
     * @param plaintext Plantilla exacta de kTemplateSize bytes.
     * @param plaintext_size Debe ser kTemplateSize.
     * @param record Buffer de salida.
     * @param record_capacity Capacidad disponible.
     * @param record_size Bytes producidos.
     */
    [[nodiscard]] esp_err_t seal(
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const RecordMetadata& metadata,
        const std::uint8_t* plaintext,
        std::size_t plaintext_size,
        std::uint8_t* record,
        std::size_t record_capacity,
        std::size_t& record_size) const;

    /** @brief Valida commit y GCM antes de entregar la plantilla en claro. */
    [[nodiscard]] esp_err_t open(
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const std::uint8_t* record,
        std::size_t record_size,
        const std::uint8_t* commit,
        std::size_t commit_size,
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        RecordMetadata* metadata = nullptr) const;

    /**
     * @brief Autentica un registro PREPARED antes de escribir su commit.
     * @warning Una validacion correcta no convierte el registro en candidato
     * activo para scan() ni read().
     */
    [[nodiscard]] esp_err_t open_prepared(
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const std::uint8_t* record,
        std::size_t record_size,
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        RecordMetadata* metadata = nullptr) const;

    /** @brief Serializa el commit redundante de una generacion. */
    [[nodiscard]] static esp_err_t encode_commit(std::uint32_t generation,
                                                 std::uint8_t* commit,
                                                 std::size_t commit_capacity,
                                                 std::size_t& commit_size);

    /** @brief Valida magic, generacion, complemento y CRC del commit. */
    [[nodiscard]] static esp_err_t validate_commit(
        const std::uint8_t* commit,
        std::size_t commit_size,
        std::uint32_t expected_generation);

private:
    [[nodiscard]] esp_err_t decrypt_payload(
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const std::uint8_t* record,
        const RecordMetadata& decoded,
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size) const;

    vault::crypto::CryptoService& crypto_;
};

static_assert(kFrameCount * kFrameSize == kTemplateSize);
static_assert(record_offset::kSensorProfile + kSensorProfileSize ==
              kAuthenticatedHeaderSize);
static_assert(record_offset::kReserved + sizeof(std::uint32_t) == kHeaderSize);
static_assert(record_offset::kCiphertextAndTag == kHeaderSize);
static_assert(record_offset::kCiphertextAndTag + kCiphertextAndTagSize ==
              kRecordSize);
static_assert(commit_offset::kCrc32 + sizeof(std::uint32_t) == kCommitSize);

}  // namespace vault::biometric
