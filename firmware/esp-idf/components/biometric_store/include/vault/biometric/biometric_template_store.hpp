/**
 * @file biometric_template_store.hpp
 * @brief Persistencia A/B autenticada de plantillas biometricas.
 * @ingroup biometric
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "esp_partition.h"

#include "vault/biometric/biometric_record_codec.hpp"
#include "vault/crypto/crypto_service.hpp"

namespace vault::biometric {

/** @brief Slot fisico dentro del par A/B de un rol. */
enum class BiometricSlot : std::uint8_t {
    A = 0,
    B = 1,
};

/** @brief Resultado autenticado o error observado para un slot. */
struct SlotScanResult {
    bool valid{false};
    esp_err_t status{ESP_ERR_NOT_FOUND};
    RecordMetadata metadata{};
};

/** @brief Estado de ambos slots y seleccion activa de un rol. */
struct RoleScanResult {
    std::array<SlotScanResult, 2> slots{};
    bool has_active{false};
    BiometricSlot active_slot{BiometricSlot::A};
    RecordMetadata active_metadata{};
};

/**
 * @brief Token efimero que vincula prepare_write() y commit_prepared().
 * @warning No debe persistirse ni reutilizarse despues del commit.
 */
struct PreparedTemplateWrite {
    bool valid{false};
    TemplateRole role{TemplateRole::Primary};
    BiometricSlot slot{BiometricSlot::A};
    bool had_previous{false};
    std::uint32_t previous_generation{};
    RecordMetadata metadata{};
};

/**
 * @brief Administra cuatro sectores Flash como dos pares A/B independientes.
 *
 * Cada rol ocupa dos slots de 4096 bytes. Un slot solo es seleccionable cuando
 * su registro FPT2 y su commit autentican. Las escrituras preparadas no
 * sustituyen la generacion activa hasta commit_prepared().
 */
class BiometricTemplateStore final {
public:
    static constexpr std::size_t kPartitionSize = 0x4000;
    static constexpr std::size_t kSlotSize = 0x1000;
    static constexpr std::size_t kCommitOffset = 0x0FF0;
    static constexpr std::uint8_t kPartitionSubtype = 0x40;
    static constexpr char kPartitionLabel[] = "bio_tpl";

    explicit BiometricTemplateStore(vault::crypto::CryptoService& crypto);

    /** @brief Localiza y valida la particion `bio_tpl` de 16 KiB. */
    [[nodiscard]] esp_err_t initialize();
    /** @return `true` si la particion fue validada. */
    [[nodiscard]] bool ready() const;

    /** @brief Autentica los dos slots y selecciona la generacion activa. */
    [[nodiscard]] esp_err_t scan(
        TemplateRole role,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        RoleScanResult& result) const;

    /** @brief Descifra la plantilla activa de un rol. */
    [[nodiscard]] esp_err_t read(
        TemplateRole role,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        RecordMetadata* metadata = nullptr) const;

    /**
     * @brief Escribe y relee un slot inactivo sin publicar su commit.
     * @param role Rol logico que se debe actualizar.
     * @param key Clave que cifra y autentica el registro FPT2.
     * @param sensor_profile Perfil FPM10A asociado a la plantilla.
     * @param plaintext Plantilla exportada que se debe proteger.
     * @param plaintext_size Longitud exacta de la plantilla.
     * @param replace_template Si es `false`, conserva el template_id vigente;
     * el primer enrolamiento y `true` generan una identidad nueva.
     * @param[out] prepared Token que debe entregarse a read_prepared() y
     * commit_prepared().
     * @return `ESP_OK` si el registro queda escrito, releido y autenticado.
     */
    [[nodiscard]] esp_err_t prepare_write(
        TemplateRole role,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const SensorProfile& sensor_profile,
        const std::uint8_t* plaintext,
        std::size_t plaintext_size,
        bool replace_template,
        PreparedTemplateWrite& prepared);

    /** @brief Autentica y relee el registro PREPARED identificado por el token. */
    [[nodiscard]] esp_err_t read_prepared(
        const PreparedTemplateWrite& prepared,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        RecordMetadata* metadata = nullptr) const;

    /** @brief Publica el registro preparado mediante un commit final. */
    [[nodiscard]] esp_err_t commit_prepared(
        const PreparedTemplateWrite& prepared,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        RecordMetadata& committed_metadata);

    /** @brief Ejecuta prepare, relectura y commit como operacion de conveniencia. */
    [[nodiscard]] esp_err_t write(
        TemplateRole role,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        const SensorProfile& sensor_profile,
        const std::uint8_t* plaintext,
        std::size_t plaintext_size,
        bool replace_template,
        RecordMetadata& committed_metadata);

    /** @brief Borra los dos slots del rol indicado. */
    [[nodiscard]] esp_err_t erase_role(TemplateRole role);
    /** @brief Borra los cuatro sectores biometricos. */
    [[nodiscard]] esp_err_t erase_all();

private:
    [[nodiscard]] static bool valid_role(TemplateRole role);
    [[nodiscard]] static std::size_t slot_base(TemplateRole role,
                                               BiometricSlot slot);
    [[nodiscard]] esp_err_t evaluate_slot(
        TemplateRole role,
        BiometricSlot slot,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        SlotScanResult& result,
        std::array<std::uint8_t, kRecordSize>& record) const;
    [[nodiscard]] esp_err_t read_committed_slot(
        TemplateRole role,
        BiometricSlot slot,
        const std::uint8_t key[vault::crypto::kAes256KeySize],
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        RecordMetadata* metadata) const;
    [[nodiscard]] esp_err_t generate_template_id(
        const RoleScanResult& scan,
        std::array<std::uint8_t, kTemplateIdSize>& output) const;
    [[nodiscard]] esp_err_t generate_nonce(
        const RoleScanResult& scan,
        std::array<std::uint8_t, vault::crypto::kGcmNonceSize>& output) const;

    vault::crypto::CryptoService& crypto_;
    BiometricRecordCodec codec_;
    const esp_partition_t* partition_{nullptr};
};

static_assert(BiometricTemplateStore::kCommitOffset + kCommitSize ==
              BiometricTemplateStore::kSlotSize);
static_assert(BiometricTemplateStore::kPartitionSize ==
              BiometricTemplateStore::kSlotSize * 4);

}  // namespace vault::biometric
