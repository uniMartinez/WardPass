/**
 * @file biometric_template_store.cpp
 * @brief Transacciones A/B de plantillas sobre la particion bio_tpl.
 */
#include "vault/biometric/biometric_template_store.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "vault/testing/fault_injection.hpp"

namespace vault::biometric {
namespace {

constexpr std::size_t kRandomAttempts = 8;

template <std::size_t Size>
bool all_value(const std::array<std::uint8_t, Size>& value,
               const std::uint8_t expected) {
    return std::all_of(value.begin(), value.end(),
                       [expected](const std::uint8_t byte) {
                           return byte == expected;
                       });
}

bool metadata_equal(const RecordMetadata& left, const RecordMetadata& right) {
    return left.generation == right.generation && left.role == right.role &&
           left.template_id == right.template_id && left.nonce == right.nonce &&
           left.sensor_profile.system_id == right.sensor_profile.system_id &&
           left.sensor_profile.capacity == right.sensor_profile.capacity &&
           left.sensor_profile.security_level ==
               right.sensor_profile.security_level &&
           left.sensor_profile.packet_length_code ==
               right.sensor_profile.packet_length_code &&
           left.sensor_profile.baud_factor ==
               right.sensor_profile.baud_factor;
}

bool recoverable_slot_error(const esp_err_t result) {
    return result == ESP_ERR_NOT_FOUND || result == ESP_ERR_INVALID_CRC ||
           result == ESP_ERR_INVALID_VERSION ||
           result == ESP_ERR_NOT_SUPPORTED ||
           result == ESP_ERR_INVALID_STATE;
}

esp_err_t injected_failure(const vault::testing::FaultPoint point) {
    return vault::testing::should_fail(point) ? ESP_FAIL : ESP_OK;
}

}  // namespace

BiometricTemplateStore::BiometricTemplateStore(
    vault::crypto::CryptoService& crypto)
    : crypto_(crypto), codec_(crypto) {}

esp_err_t BiometricTemplateStore::initialize() {
    partition_ = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA,
        static_cast<esp_partition_subtype_t>(kPartitionSubtype),
        kPartitionLabel);
    if (partition_ == nullptr) {
        return ESP_ERR_NOT_FOUND;
    }
    if (partition_->size != kPartitionSize || partition_->erase_size == 0 ||
        (kSlotSize % partition_->erase_size) != 0) {
        partition_ = nullptr;
        return ESP_ERR_INVALID_SIZE;
    }
    // esp_partition_t::encrypted describe el cifrado efectivo en ejecucion,
    // no solo el flag declarado en partitions.csv. ESP-IDF lo mantiene en
    // false mientras Flash Encryption esta deshabilitado, que es el perfil de
    // desarrollo actual. El contrato FPT2 aporta AES-GCM de aplicacion y la
    // Fase 1 verifica por separado el flag encrypted de la tabla.
    if (partition_->readonly) {
        partition_ = nullptr;
        return ESP_ERR_INVALID_STATE;
    }
    return ESP_OK;
}

bool BiometricTemplateStore::ready() const {
    return partition_ != nullptr;
}

/**
 * @details Autentica ambos slots del rol. Selecciona la mayor generacion valida
 * y rechaza un empate que represente dos identidades diferentes.
 */
esp_err_t BiometricTemplateStore::scan(
    const TemplateRole role,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    RoleScanResult& result) const {
    result = {};
    if (key == nullptr || !valid_role(role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kRecordSize> record_a{};
    std::array<std::uint8_t, kRecordSize> record_b{};
    const esp_err_t result_a =
        evaluate_slot(role, BiometricSlot::A, key, result.slots[0], record_a);
    const esp_err_t result_b =
        evaluate_slot(role, BiometricSlot::B, key, result.slots[1], record_b);

    esp_err_t selection_result = ESP_OK;
    if (result.slots[0].valid && result.slots[1].valid) {
        const std::uint32_t generation_a = result.slots[0].metadata.generation;
        const std::uint32_t generation_b = result.slots[1].metadata.generation;
        if (generation_a == generation_b) {
            if (!std::equal(record_a.begin(), record_a.end(), record_b.begin())) {
                selection_result = ESP_ERR_INVALID_STATE;
            } else {
                result.has_active = true;
                result.active_slot = BiometricSlot::A;
                result.active_metadata = result.slots[0].metadata;
            }
        } else {
            const bool select_a = generation_a > generation_b;
            result.has_active = true;
            result.active_slot = select_a ? BiometricSlot::A : BiometricSlot::B;
            result.active_metadata =
                result.slots[select_a ? 0U : 1U].metadata;
        }
    } else if (result.slots[0].valid || result.slots[1].valid) {
        const bool select_a = result.slots[0].valid;
        result.has_active = true;
        result.active_slot = select_a ? BiometricSlot::A : BiometricSlot::B;
        result.active_metadata = result.slots[select_a ? 0U : 1U].metadata;
    } else if (!recoverable_slot_error(result_a)) {
        selection_result = result_a;
    } else if (!recoverable_slot_error(result_b)) {
        selection_result = result_b;
    } else {
        selection_result = ESP_ERR_NOT_FOUND;
    }

    vault::crypto::CryptoService::secure_zero(record_a.data(), record_a.size());
    vault::crypto::CryptoService::secure_zero(record_b.data(), record_b.size());
    return selection_result;
}

esp_err_t BiometricTemplateStore::read(
    const TemplateRole role,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    RecordMetadata* metadata) const {
    plaintext_size = 0;
    if (metadata != nullptr) {
        *metadata = {};
    }
    if (key == nullptr || plaintext == nullptr || !valid_role(role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (plaintext_capacity < kTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);

    RoleScanResult scan_result{};
    esp_err_t result = scan(role, key, scan_result);
    RecordMetadata opened{};
    if (result == ESP_OK) {
        result = read_committed_slot(role,
                                     scan_result.active_slot,
                                     key,
                                     plaintext,
                                     plaintext_capacity,
                                     plaintext_size,
                                     &opened);
    }
    if (result == ESP_OK &&
        !metadata_equal(opened, scan_result.active_metadata)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result != ESP_OK) {
        plaintext_size = 0;
        vault::crypto::CryptoService::secure_zero(plaintext, kTemplateSize);
        return result;
    }
    if (metadata != nullptr) {
        *metadata = opened;
    }
    return ESP_OK;
}

/**
 * @details Elige el slot inactivo, borra su sector, escribe un FPT2 sin commit
 * y lo relee para comprobar autenticidad antes de devolver el token preparado.
 */
esp_err_t BiometricTemplateStore::prepare_write(
    const TemplateRole role,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const SensorProfile& sensor_profile,
    const std::uint8_t* plaintext,
    const std::size_t plaintext_size,
    const bool replace_template,
    PreparedTemplateWrite& prepared) {
    prepared = {};
    if (key == nullptr || plaintext == nullptr || !valid_role(role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (plaintext_size != kTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (!ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    RoleScanResult current{};
    esp_err_t result = scan(role, key, current);
    if (result == ESP_ERR_NOT_FOUND) {
        current = {};
        result = ESP_OK;
    }
    if (result != ESP_OK) {
        return result;
    }

    RecordMetadata candidate{};
    candidate.role = role;
    candidate.sensor_profile = sensor_profile;
    if (current.has_active) {
        if (current.active_metadata.generation == UINT32_MAX) {
            return ESP_ERR_INVALID_STATE;
        }
        candidate.generation = current.active_metadata.generation + 1U;
    } else {
        candidate.generation = 1;
    }

    if (current.has_active && !replace_template) {
        candidate.template_id = current.active_metadata.template_id;
    } else {
        result = generate_template_id(current, candidate.template_id);
    }
    if (result == ESP_OK) {
        result = generate_nonce(current, candidate.nonce);
    }

    std::array<std::uint8_t, kRecordSize> record{};
    std::array<std::uint8_t, kRecordSize> verified_record{};
    std::array<std::uint8_t, kTemplateSize> verified_plaintext{};
    auto wipe = [&]() {
        vault::crypto::CryptoService::secure_zero(record.data(), record.size());
        vault::crypto::CryptoService::secure_zero(verified_record.data(),
                                                   verified_record.size());
        vault::crypto::CryptoService::secure_zero(verified_plaintext.data(),
                                                   verified_plaintext.size());
    };

    std::size_t record_size = 0;
    if (result == ESP_OK) {
        result = codec_.seal(key,
                             candidate,
                             plaintext,
                             plaintext_size,
                             record.data(),
                             record.size(),
                             record_size);
    }
    const BiometricSlot target =
        !current.has_active || current.active_slot == BiometricSlot::B
            ? BiometricSlot::A
            : BiometricSlot::B;
    const std::size_t base = slot_base(role, target);
    if (result == ESP_OK) {
        result = injected_failure(vault::testing::FaultPoint::BeforeBiometricErase);
    }
    if (result == ESP_OK) {
        result = esp_partition_erase_range(partition_, base, kSlotSize);
    }
    if (result == ESP_OK) {
        result = injected_failure(vault::testing::FaultPoint::AfterBiometricErase);
    }
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::BeforeBiometricPreparedWrite);
    }
    if (result == ESP_OK) {
        result = esp_partition_write(partition_, base, record.data(), record_size);
    }
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::AfterBiometricPreparedWrite);
    }
    if (result == ESP_OK) {
        result = esp_partition_read(partition_,
                                    base,
                                    verified_record.data(),
                                    verified_record.size());
    }
    if (result == ESP_OK && verified_record != record) {
        result = ESP_ERR_INVALID_CRC;
    }

    std::size_t verified_plaintext_size = 0;
    RecordMetadata verified_metadata{};
    if (result == ESP_OK) {
        result = codec_.open_prepared(key,
                                      verified_record.data(),
                                      verified_record.size(),
                                      verified_plaintext.data(),
                                      verified_plaintext.size(),
                                      verified_plaintext_size,
                                      &verified_metadata);
    }
    if (result == ESP_OK &&
        (verified_plaintext_size != plaintext_size ||
         !vault::crypto::CryptoService::constant_time_equal(
             verified_plaintext.data(), plaintext, plaintext_size) ||
         !metadata_equal(verified_metadata, candidate))) {
        result = ESP_ERR_INVALID_STATE;
    }
    vault::crypto::CryptoService::secure_zero(verified_plaintext.data(),
                                               verified_plaintext.size());
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::AfterBiometricPreparedVerify);
    }
    if (result == ESP_OK) {
        prepared.valid = true;
        prepared.role = role;
        prepared.slot = target;
        prepared.had_previous = current.has_active;
        prepared.previous_generation =
            current.has_active ? current.active_metadata.generation : 0;
        prepared.metadata = candidate;
    }
    wipe();
    return result;
}

esp_err_t BiometricTemplateStore::read_prepared(
    const PreparedTemplateWrite& prepared,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    RecordMetadata* metadata) const {
    plaintext_size = 0;
    if (metadata != nullptr) {
        *metadata = {};
    }
    if (!prepared.valid || key == nullptr || plaintext == nullptr ||
        !valid_role(prepared.role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kRecordSize> record{};
    std::array<std::uint8_t, kCommitSize> commit{};
    const std::size_t base = slot_base(prepared.role, prepared.slot);
    esp_err_t result = esp_partition_read(
        partition_, base, record.data(), record.size());
    if (result == ESP_OK) {
        result = esp_partition_read(partition_,
                                    base + kCommitOffset,
                                    commit.data(),
                                    commit.size());
    }
    if (result == ESP_OK && !all_value(commit, 0xFF)) {
        result = ESP_ERR_INVALID_STATE;
    }
    RecordMetadata opened{};
    if (result == ESP_OK) {
        result = codec_.open_prepared(key,
                                      record.data(),
                                      record.size(),
                                      plaintext,
                                      plaintext_capacity,
                                      plaintext_size,
                                      &opened);
    }
    if (result == ESP_OK && !metadata_equal(opened, prepared.metadata)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK && metadata != nullptr) {
        *metadata = opened;
    }
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(plaintext,
                                                   plaintext_capacity);
        plaintext_size = 0;
    }
    vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    return result;
}

/**
 * @details Comprueba que la generacion de origen no haya cambiado, escribe y
 * relee el commit y vuelve a escanear el rol para confirmar la publicacion.
 */
esp_err_t BiometricTemplateStore::commit_prepared(
    const PreparedTemplateWrite& prepared,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    RecordMetadata& committed_metadata) {
    committed_metadata = {};
    if (!prepared.valid || key == nullptr || !valid_role(prepared.role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    RoleScanResult current{};
    esp_err_t result = scan(prepared.role, key, current);
    if (prepared.had_previous) {
        if (result != ESP_OK || !current.has_active ||
            current.active_metadata.generation != prepared.previous_generation ||
            current.active_slot == prepared.slot) {
            return ESP_ERR_INVALID_STATE;
        }
    } else if (result != ESP_ERR_NOT_FOUND) {
        return result == ESP_OK ? ESP_ERR_INVALID_STATE : result;
    }

    std::array<std::uint8_t, kTemplateSize> plaintext{};
    std::size_t plaintext_size = 0;
    RecordMetadata verified_metadata{};
    result = read_prepared(prepared,
                           key,
                           plaintext.data(),
                           plaintext.size(),
                           plaintext_size,
                           &verified_metadata);
    vault::crypto::CryptoService::secure_zero(plaintext.data(),
                                               plaintext.size());
    if (result == ESP_OK &&
        (plaintext_size != kTemplateSize ||
         !metadata_equal(verified_metadata, prepared.metadata))) {
        result = ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kCommitSize> commit{};
    std::array<std::uint8_t, kCommitSize> verified_commit{};
    std::size_t commit_size = 0;
    if (result == ESP_OK) {
        result = BiometricRecordCodec::encode_commit(
            prepared.metadata.generation,
            commit.data(),
            commit.size(),
            commit_size);
    }
    const std::size_t commit_address =
        slot_base(prepared.role, prepared.slot) + kCommitOffset;
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::BeforeBiometricCommitWrite);
    }
    if (result == ESP_OK) {
        result = esp_partition_write(
            partition_, commit_address, commit.data(), commit_size);
    }
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::AfterBiometricCommitWrite);
    }
    if (result == ESP_OK) {
        result = esp_partition_read(partition_,
                                    commit_address,
                                    verified_commit.data(),
                                    verified_commit.size());
    }
    if (result == ESP_OK && verified_commit != commit) {
        result = ESP_ERR_INVALID_CRC;
    }
    if (result == ESP_OK) {
        result = BiometricRecordCodec::validate_commit(
            verified_commit.data(),
            verified_commit.size(),
            prepared.metadata.generation);
    }
    if (result == ESP_OK) {
        result = injected_failure(
            vault::testing::FaultPoint::AfterBiometricCommitVerify);
    }
    if (result == ESP_OK) {
        committed_metadata = prepared.metadata;
    }
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    vault::crypto::CryptoService::secure_zero(verified_commit.data(),
                                               verified_commit.size());
    return result;
}

esp_err_t BiometricTemplateStore::write(
    const TemplateRole role,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    const SensorProfile& sensor_profile,
    const std::uint8_t* plaintext,
    const std::size_t plaintext_size,
    const bool replace_template,
    RecordMetadata& committed_metadata) {
    PreparedTemplateWrite prepared{};
    esp_err_t result = prepare_write(role,
                                     key,
                                     sensor_profile,
                                     plaintext,
                                     plaintext_size,
                                     replace_template,
                                     prepared);
    if (result == ESP_OK) {
        result = commit_prepared(prepared, key, committed_metadata);
    }
    return result;
}

esp_err_t BiometricTemplateStore::erase_role(const TemplateRole role) {
    if (!valid_role(role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready()) {
        return ESP_ERR_INVALID_STATE;
    }
    for (const BiometricSlot slot : {BiometricSlot::A, BiometricSlot::B}) {
        esp_err_t result = injected_failure(
            vault::testing::FaultPoint::BeforeBiometricErase);
        if (result == ESP_OK) {
            result = esp_partition_erase_range(
                partition_, slot_base(role, slot), kSlotSize);
        }
        if (result == ESP_OK) {
            result = injected_failure(
                vault::testing::FaultPoint::AfterBiometricErase);
        }
        if (result != ESP_OK) {
            return result;
        }
    }
    return ESP_OK;
}

esp_err_t BiometricTemplateStore::erase_all() {
    esp_err_t result = erase_role(TemplateRole::Primary);
    if (result == ESP_OK) {
        result = erase_role(TemplateRole::Backup);
    }
    return result;
}

bool BiometricTemplateStore::valid_role(const TemplateRole role) {
    return role == TemplateRole::Primary || role == TemplateRole::Backup;
}

std::size_t BiometricTemplateStore::slot_base(const TemplateRole role,
                                               const BiometricSlot slot) {
    const std::size_t role_index =
        role == TemplateRole::Primary ? 0U : 1U;
    return (role_index * 2U + static_cast<std::size_t>(slot)) * kSlotSize;
}

esp_err_t BiometricTemplateStore::evaluate_slot(
    const TemplateRole role,
    const BiometricSlot slot,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    SlotScanResult& result,
    std::array<std::uint8_t, kRecordSize>& record) const {
    result = {};
    std::array<std::uint8_t, kCommitSize> commit{};
    std::array<std::uint8_t, kTemplateSize> plaintext{};
    const std::size_t base = slot_base(role, slot);
    esp_err_t operation =
        esp_partition_read(partition_, base, record.data(), record.size());
    if (operation == ESP_OK) {
        operation = esp_partition_read(partition_,
                                       base + kCommitOffset,
                                       commit.data(),
                                       commit.size());
    }
    if (operation == ESP_OK && all_value(commit, 0xFF)) {
        operation = ESP_ERR_NOT_FOUND;
    }
    std::size_t plaintext_size = 0;
    RecordMetadata metadata{};
    if (operation == ESP_OK) {
        operation = codec_.open(key,
                                record.data(),
                                record.size(),
                                commit.data(),
                                commit.size(),
                                plaintext.data(),
                                plaintext.size(),
                                plaintext_size,
                                &metadata);
    }
    if (operation == ESP_OK &&
        (plaintext_size != kTemplateSize || metadata.role != role)) {
        operation = ESP_ERR_INVALID_CRC;
    }
    if (operation == ESP_OK) {
        result.valid = true;
        result.metadata = metadata;
    }
    result.status = operation;
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    vault::crypto::CryptoService::secure_zero(plaintext.data(), plaintext.size());
    return operation;
}

esp_err_t BiometricTemplateStore::read_committed_slot(
    const TemplateRole role,
    const BiometricSlot slot,
    const std::uint8_t key[vault::crypto::kAes256KeySize],
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    RecordMetadata* metadata) const {
    std::array<std::uint8_t, kRecordSize> record{};
    std::array<std::uint8_t, kCommitSize> commit{};
    const std::size_t base = slot_base(role, slot);
    esp_err_t result =
        esp_partition_read(partition_, base, record.data(), record.size());
    if (result == ESP_OK) {
        result = esp_partition_read(partition_,
                                    base + kCommitOffset,
                                    commit.data(),
                                    commit.size());
    }
    if (result == ESP_OK) {
        result = codec_.open(key,
                             record.data(),
                             record.size(),
                             commit.data(),
                             commit.size(),
                             plaintext,
                             plaintext_capacity,
                             plaintext_size,
                             metadata);
    }
    vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    return result;
}

esp_err_t BiometricTemplateStore::generate_template_id(
    const RoleScanResult& scan,
    std::array<std::uint8_t, kTemplateIdSize>& output) const {
    for (std::size_t attempt = 0; attempt < kRandomAttempts; ++attempt) {
        esp_err_t result = crypto_.random(output.data(), output.size());
        if (result != ESP_OK) {
            vault::crypto::CryptoService::secure_zero(output.data(),
                                                       output.size());
            return result;
        }
        bool collision = all_value(output, 0);
        for (const SlotScanResult& slot : scan.slots) {
            collision = collision || (slot.valid && slot.metadata.template_id == output);
        }
        if (!collision) {
            return ESP_OK;
        }
    }
    vault::crypto::CryptoService::secure_zero(output.data(), output.size());
    return ESP_ERR_INVALID_STATE;
}

esp_err_t BiometricTemplateStore::generate_nonce(
    const RoleScanResult& scan,
    std::array<std::uint8_t, vault::crypto::kGcmNonceSize>& output) const {
    for (std::size_t attempt = 0; attempt < kRandomAttempts; ++attempt) {
        esp_err_t result = crypto_.random(output.data(), output.size());
        if (result != ESP_OK) {
            vault::crypto::CryptoService::secure_zero(output.data(),
                                                       output.size());
            return result;
        }
        bool collision = all_value(output, 0);
        for (const SlotScanResult& slot : scan.slots) {
            collision = collision || (slot.valid && slot.metadata.nonce == output);
        }
        if (!collision) {
            return ESP_OK;
        }
    }
    vault::crypto::CryptoService::secure_zero(output.data(), output.size());
    return ESP_ERR_INVALID_STATE;
}

}  // namespace vault::biometric
