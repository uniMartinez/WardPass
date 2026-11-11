/**
 * @file recovery_backup_store.cpp
 * @brief Seleccion y publicacion A/B sobre un dispositivo de bloques raw.
 */
#include "vault/backup/recovery_backup_store.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "sdkconfig.h"

namespace vault::backup {
namespace {

constexpr std::uint32_t kWrapperBlockOffset =
    kRecoveryWrapperByteOffset / kRecoveryLogicalBlockSize;
constexpr std::uint32_t kFirstReservedWholeBlock = kWrapperBlockOffset + 1;
constexpr std::uint32_t kReservedWholeBlockCount =
    kRecoveryCommitBlockOffset - kFirstReservedWholeBlock;
bool same_identity(const RecoverySlotMetadata& left,
                   const RecoverySlotMetadata& right) {
    return left.envelope.vault_id == right.envelope.vault_id &&
           left.envelope.kdf_identifier == right.envelope.kdf_identifier &&
           left.envelope.kdf_version == right.envelope.kdf_version &&
           left.envelope.password_salt == right.envelope.password_salt &&
           left.envelope.pbkdf2_iterations ==
               right.envelope.pbkdf2_iterations &&
           left.envelope.recovery_mix_salt ==
               right.envelope.recovery_mix_salt &&
           left.envelope.recovery_nonce == right.envelope.recovery_nonce &&
           left.wrapper_sha256 == right.wrapper_sha256;
}

bool all_zero(const std::uint8_t* input, const std::size_t input_size) {
    return std::all_of(input, input + input_size,
                       [](const std::uint8_t value) { return value == 0; });
}

bool invalid_candidate_result(const esp_err_t result) {
    return result == ESP_ERR_INVALID_CRC ||
           result == ESP_ERR_INVALID_VERSION ||
           result == ESP_ERR_NOT_SUPPORTED;
}

bool invalid_recovery_candidate_result(const esp_err_t result) {
    return invalid_candidate_result(result) || result == ESP_ERR_INVALID_STATE;
}

}  // namespace

RecoveryBackupStore::RecoveryBackupStore(
    RawBlockDevice& blocks,
    vault::crypto::CryptoService& crypto)
    : blocks_(blocks), crypto_(crypto), format_(crypto) {}

std::uint32_t RecoveryBackupStore::first_block(const BackupSlot slot) {
    return slot == BackupSlot::A ? kRecoverySlotABlock : kRecoverySlotBBlock;
}

esp_err_t RecoveryBackupStore::format_media() {
    if (!blocks_.ready() || blocks_.block_count() < kRecoveryTotalBlocks) {
        return ESP_ERR_INVALID_STATE;
    }
    std::array<std::uint8_t, kRecoverySuperblockSize> superblock{};
    esp_err_t result = RecoveryBackupFormat::encode_superblock(
        superblock.data(), superblock.size());
    if (result == ESP_OK) {
        result = blocks_.write_blocks(kRecoverySuperblockBlock,
                                      kRecoverySuperblockSize /
                                          kRecoveryLogicalBlockSize,
                                      superblock.data());
    }
    if (result == ESP_OK) {
        superblock.fill(0);
        result = blocks_.read_blocks(
            kRecoverySuperblockBlock,
            kRecoverySuperblockSize / kRecoveryLogicalBlockSize,
            superblock.data());
    }
    if (result == ESP_OK) {
        result = RecoveryBackupFormat::validate_superblock(
            superblock.data(), superblock.size());
    }

    std::array<std::uint8_t, kRecoveryCommitSize> commit_block{};
    for (const BackupSlot slot : {BackupSlot::A, BackupSlot::B}) {
        if (result != ESP_OK) {
            break;
        }
        result = blocks_.write_blocks(first_block(slot) +
                                          kRecoveryCommitBlockOffset,
                                      1, commit_block.data());
        if (result == ESP_OK) {
            commit_block.fill(0xA5);
            result = blocks_.read_blocks(first_block(slot) +
                                              kRecoveryCommitBlockOffset,
                                          1, commit_block.data());
        }
        if (result == ESP_OK &&
            !all_zero(commit_block.data(), commit_block.size())) {
            result = ESP_ERR_INVALID_CRC;
        }
        commit_block.fill(0);
    }
    vault::crypto::CryptoService::secure_zero(superblock.data(),
                                               superblock.size());
    vault::crypto::CryptoService::secure_zero(commit_block.data(),
                                               commit_block.size());
    return result;
}

esp_err_t RecoveryBackupStore::validate_media() {
    if (!blocks_.ready() || blocks_.block_count() < kRecoveryTotalBlocks) {
        return ESP_ERR_INVALID_STATE;
    }
    std::array<std::uint8_t, kRecoverySuperblockSize> superblock{};
    esp_err_t result = blocks_.read_blocks(
        kRecoverySuperblockBlock,
        kRecoverySuperblockSize / kRecoveryLogicalBlockSize,
        superblock.data());
    if (result == ESP_OK) {
        result = RecoveryBackupFormat::validate_superblock(
            superblock.data(), superblock.size());
    }
    vault::crypto::CryptoService::secure_zero(superblock.data(),
                                               superblock.size());
    return result;
}

esp_err_t RecoveryBackupStore::read_wrapper_and_reserved(
    const BackupSlot slot,
    std::uint8_t wrapper[kRecoveryWrapperSize]) {
    std::array<std::uint8_t, kRecoveryLogicalBlockSize> block{};
    esp_err_t result = blocks_.read_blocks(
        first_block(slot) + kWrapperBlockOffset, 1, block.data());
    if (result == ESP_OK) {
        std::copy_n(block.begin(), kRecoveryWrapperSize, wrapper);
        if (!all_zero(block.data() + kRecoveryWrapperSize,
                      block.size() - kRecoveryWrapperSize)) {
            result = ESP_ERR_INVALID_CRC;
        }
    }
    for (std::uint32_t offset = 0;
         result == ESP_OK && offset < kReservedWholeBlockCount;
         ++offset) {
        result = blocks_.read_blocks(first_block(slot) +
                                         kFirstReservedWholeBlock + offset,
                                     1, block.data());
        if (result == ESP_OK && !all_zero(block.data(), block.size())) {
            result = ESP_ERR_INVALID_CRC;
        }
    }
    vault::crypto::CryptoService::secure_zero(block.data(), block.size());
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
    }
    return result;
}

esp_err_t RecoveryBackupStore::read_candidate(
    const BackupSlot slot,
    const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t wrapper[kRecoveryWrapperSize],
    SlotCandidate& candidate) {
    candidate = {};
    if (backup_auth_key == nullptr || image == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    esp_err_t result = blocks_.read_blocks(first_block(slot), 1,
                                            candidate.header.data());
    if (result == ESP_OK) {
        result = format_.validate_prepared_header(
            candidate.header.data(), candidate.header.size(), backup_auth_key,
            candidate.metadata);
    }
    if (result == ESP_OK && candidate.metadata.slot != slot) {
        result = ESP_ERR_INVALID_CRC;
    }

    std::array<std::uint8_t, kRecoveryCommitSize> commit{};
    if (result == ESP_OK) {
        result = blocks_.read_blocks(first_block(slot) +
                                         kRecoveryCommitBlockOffset,
                                     1, commit.data());
    }
    if (result == ESP_OK) {
        result = format_.validate_commit(
            commit.data(), commit.size(), candidate.metadata,
            candidate.header.data(), candidate.header.size());
    }
    if (result == ESP_OK) {
        result = blocks_.read_blocks(first_block(slot) +
                                         kRecoveryImageBlockOffset,
                                     kRecoveryImageSize /
                                         kRecoveryLogicalBlockSize,
                                     image);
    }
    if (result == ESP_OK) {
        result = read_wrapper_and_reserved(slot, wrapper);
    }
    if (result == ESP_OK) {
        result = format_.verify_payloads(candidate.metadata, image,
                                         kRecoveryImageSize, wrapper,
                                         kRecoveryWrapperSize);
    }
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    if (result != ESP_OK) {
        candidate = {};
        vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
        return result;
    }
    candidate.valid = true;
    return ESP_OK;
}

/**
 * @details Elige la mayor generacion valida. Un empate con distinta identidad o
 * distinto hash se trata como conflicto y no se resuelve por orden fisico.
 */
esp_err_t RecoveryBackupStore::choose_latest(
    const SlotCandidate& a,
    const SlotCandidate& b,
    const SlotCandidate*& latest) const {
    latest = nullptr;
    if (!a.valid && !b.valid) {
        return ESP_ERR_NOT_FOUND;
    }
    if (a.valid && b.valid &&
        a.metadata.generation == b.metadata.generation &&
        (a.metadata.image_sha256 != b.metadata.image_sha256 ||
         !same_identity(a.metadata, b.metadata))) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!b.valid ||
        (a.valid && a.metadata.generation >= b.metadata.generation)) {
        latest = &a;
    } else {
        latest = &b;
    }
    return ESP_OK;
}

esp_err_t RecoveryBackupStore::load_latest(
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t wrapper[kRecoveryWrapperSize],
    RecoveryBackupSelection& selection) {
    selection = {};
    if (vault_key == nullptr || image == nullptr || wrapper == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    esp_err_t result = validate_media();
    std::array<std::uint8_t, vault::crypto::kSha256Size> backup_auth_key{};
    if (result == ESP_OK) {
        result = format_.derive_backup_auth_key(vault_key,
                                                backup_auth_key.data());
    }

    SlotCandidate a{};
    SlotCandidate b{};
    std::array<std::uint8_t, kRecoveryWrapperSize> candidate_wrapper{};
    if (result == ESP_OK) {
        const esp_err_t a_result = read_candidate(
            BackupSlot::A, backup_auth_key.data(), image, image_capacity,
            candidate_wrapper.data(), a);
        const esp_err_t b_result = read_candidate(
            BackupSlot::B, backup_auth_key.data(), image, image_capacity,
            candidate_wrapper.data(), b);
        if (a_result != ESP_OK && !invalid_candidate_result(a_result)) {
            result = a_result;
        }
        if (result == ESP_OK && b_result != ESP_OK &&
            !invalid_candidate_result(b_result)) {
            result = b_result;
        }
        const SlotCandidate* latest = nullptr;
        if (result == ESP_OK) {
            result = choose_latest(a, b, latest);
        }
        if (result == ESP_OK && latest != nullptr) {
            result = read_candidate(latest->metadata.slot,
                                    backup_auth_key.data(), image,
                                    image_capacity, wrapper, a);
            if (result == ESP_OK) {
                selection.valid = true;
                selection.metadata = a.metadata;
            }
        }
    }
    vault::crypto::CryptoService::secure_zero(backup_auth_key.data(),
                                               backup_auth_key.size());
    vault::crypto::CryptoService::secure_zero(candidate_wrapper.data(),
                                               candidate_wrapper.size());
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
    }
    return result;
}

esp_err_t RecoveryBackupStore::read_recovery_candidate(
    const BackupSlot slot,
    const std::uint8_t* master_password,
    const std::size_t password_size,
    const std::uint8_t recovery_key[kRecoveryKeySize],
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t wrapper[kRecoveryWrapperSize],
    RecoverySlotCandidate& candidate,
    RecoverySlotDiagnostic& diagnostic) {
    candidate = {};
    diagnostic = {};
    diagnostic.attempted = true;
    diagnostic.stage = "ARGUMENTOS";
    if (master_password == nullptr || password_size == 0 ||
        recovery_key == nullptr || image == nullptr || wrapper == nullptr) {
        diagnostic.result = ESP_ERR_INVALID_ARG;
        return ESP_ERR_INVALID_ARG;
    }
    if (image_capacity < kRecoveryImageSize) {
        diagnostic.result = ESP_ERR_INVALID_SIZE;
        return ESP_ERR_INVALID_SIZE;
    }

    diagnostic.stage = "LEER CABECERA";
    esp_err_t result = blocks_.read_blocks(first_block(slot), 1,
                                            candidate.header.data());
    if (result == ESP_OK) {
        diagnostic.stage = "ESTRUCTURA CABECERA";
        result = format_.inspect_prepared_header(
            candidate.header.data(), candidate.header.size(),
            candidate.metadata);
    }
    if (result == ESP_OK && candidate.metadata.slot != slot) {
        diagnostic.stage = "IDENTIDAD RANURA";
        result = ESP_ERR_INVALID_CRC;
    }

    std::array<std::uint8_t, kRecoveryCommitSize> commit{};
    if (result == ESP_OK) {
        diagnostic.stage = "LEER COMMIT";
        result = blocks_.read_blocks(first_block(slot) +
                                         kRecoveryCommitBlockOffset,
                                     1, commit.data());
    }
    if (result == ESP_OK) {
        diagnostic.stage = "VALIDAR COMMIT";
        result = format_.validate_commit(
            commit.data(), commit.size(), candidate.metadata,
            candidate.header.data(), candidate.header.size());
    }
    if (result == ESP_OK) {
        diagnostic.stage = "SOBRE Y RESERVA";
        result = read_wrapper_and_reserved(slot, wrapper);
    }
    if (result == ESP_OK) {
        diagnostic.stage = "ABRIR SOBRE GCM";
        RecoveryWrapperDiagnostic* wrapper_diagnostic = nullptr;
#if CONFIG_VAULT_RECOVERY_DIAGNOSTICS
        // Observacion previa sin cambiar el resultado ni autenticar la cabecera.
        std::array<std::uint8_t, vault::crypto::kSha256Size> wrapper_hash{};
        diagnostic.wrapper_hash_attempted = true;
        diagnostic.wrapper_hash_result = crypto_.sha256(
            wrapper, kRecoveryWrapperSize, wrapper_hash.data());
        diagnostic.wrapper_hash_matches =
            diagnostic.wrapper_hash_result == ESP_OK &&
            vault::crypto::CryptoService::constant_time_equal(
                wrapper_hash.data(), candidate.metadata.wrapper_sha256.data(),
                wrapper_hash.size());
        vault::crypto::CryptoService::secure_zero(wrapper_hash.data(), wrapper_hash.size());
        wrapper_diagnostic = &diagnostic.wrapper;
#endif
        result = format_.open_wrapper(
            candidate.metadata.envelope, master_password, password_size,
            recovery_key, wrapper, candidate.vault_key.data(), wrapper_diagnostic);
#if CONFIG_VAULT_RECOVERY_DIAGNOSTICS
        if (result != ESP_OK) diagnostic.stage = diagnostic.wrapper.stage;
#endif
    }

    std::array<std::uint8_t, vault::crypto::kSha256Size> backup_auth_key{};
    if (result == ESP_OK) {
        diagnostic.stage = "DERIVAR CLAVE HMAC";
        result = format_.derive_backup_auth_key(candidate.vault_key.data(),
                                                backup_auth_key.data());
    }
    RecoverySlotMetadata authenticated_metadata{};
    if (result == ESP_OK) {
        diagnostic.stage = "AUTENTICAR CABECERA";
        result = format_.validate_prepared_header(
            candidate.header.data(), candidate.header.size(),
            backup_auth_key.data(), authenticated_metadata);
    }
    if (result == ESP_OK &&
        (authenticated_metadata.generation != candidate.metadata.generation ||
         authenticated_metadata.slot != candidate.metadata.slot ||
         !same_identity(authenticated_metadata, candidate.metadata))) {
        diagnostic.stage = "COHERENCIA CABECERA";
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        diagnostic.stage = "LEER IMAGEN";
        result = blocks_.read_blocks(first_block(slot) +
                                         kRecoveryImageBlockOffset,
                                     kRecoveryImageSize /
                                         kRecoveryLogicalBlockSize,
                                     image);
    }
    if (result == ESP_OK) {
        diagnostic.stage = "HASH IMAGEN Y SOBRE";
        result = format_.verify_payloads(authenticated_metadata, image,
                                         kRecoveryImageSize, wrapper,
                                         kRecoveryWrapperSize);
    }
    diagnostic.result = result;
    vault::crypto::CryptoService::secure_zero(backup_auth_key.data(),
                                               backup_auth_key.size());
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    if (result != ESP_OK) {
        candidate = {};
        vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
        return result;
    }
    candidate.metadata = authenticated_metadata;
    candidate.valid = true;
    diagnostic.stage = "COMPLETA";
    return ESP_OK;
}

esp_err_t RecoveryBackupStore::recover_latest(
    const std::uint8_t* master_password,
    const std::size_t password_size,
    const std::uint8_t recovery_key[kRecoveryKeySize],
    std::uint8_t* image,
    const std::size_t image_capacity,
    std::uint8_t* comparison_image,
    const std::size_t comparison_image_capacity,
    std::uint8_t wrapper[kRecoveryWrapperSize],
    std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    RecoveryBackupSelection& selection) {
    selection = {};
    recovery_diagnostic_ = {};
    recovery_diagnostic_.stage = "ARGUMENTOS RESPALDO";
    if (master_password == nullptr || password_size == 0 ||
        recovery_key == nullptr || image == nullptr ||
        comparison_image == nullptr || image == comparison_image ||
        wrapper == nullptr || vault_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_capacity < kRecoveryImageSize ||
        comparison_image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    recovery_diagnostic_.stage = "SD ESTRUCTURA";
    esp_err_t result = validate_media();
    RecoverySlotCandidate a{};
    RecoverySlotCandidate b{};
    std::array<std::uint8_t, kRecoveryWrapperSize> wrapper_a{};
    std::array<std::uint8_t, kRecoveryWrapperSize> wrapper_b{};
    if (result == ESP_OK) {
        recovery_diagnostic_.stage = "LEER RANURAS A/B";
        const esp_err_t a_result = read_recovery_candidate(
            BackupSlot::A, master_password, password_size, recovery_key, image,
            image_capacity, wrapper_a.data(), a, recovery_diagnostic_.slots[0]);
        const esp_err_t b_result = read_recovery_candidate(
            BackupSlot::B, master_password, password_size, recovery_key,
            comparison_image, comparison_image_capacity, wrapper_b.data(), b,
            recovery_diagnostic_.slots[1]);
        if (a_result != ESP_OK && !invalid_recovery_candidate_result(a_result)) {
            result = a_result;
        }
        if (result == ESP_OK && b_result != ESP_OK &&
            !invalid_recovery_candidate_result(b_result)) {
            result = b_result;
        }
    }

    const SlotCandidate* latest = nullptr;
    if (result == ESP_OK) {
        recovery_diagnostic_.stage = "ELEGIR RANURA";
        result = choose_latest(a, b, latest);
    }
    if (result == ESP_OK && a.valid && b.valid &&
        !same_identity(a.metadata, b.metadata)) {
        recovery_diagnostic_.stage = "IDENTIDAD A/B";
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK && latest != nullptr) {
        const bool use_a = latest->metadata.slot == BackupSlot::A;
        const RecoverySlotCandidate& selected = use_a ? a : b;
        const auto& selected_wrapper = use_a ? wrapper_a : wrapper_b;
        if (!use_a) {
            std::memcpy(image, comparison_image, kRecoveryImageSize);
        }
        std::memcpy(wrapper, selected_wrapper.data(), kRecoveryWrapperSize);
        std::memcpy(vault_key, selected.vault_key.data(),
                    vault::crypto::kAes256KeySize);
        selection.valid = true;
        selection.metadata = selected.metadata;
        recovery_diagnostic_.stage = "COMPLETA";
    }

    vault::crypto::CryptoService::secure_zero(a.vault_key.data(),
                                               a.vault_key.size());
    vault::crypto::CryptoService::secure_zero(b.vault_key.data(),
                                               b.vault_key.size());
    vault::crypto::CryptoService::secure_zero(wrapper_a.data(),
                                               wrapper_a.size());
    vault::crypto::CryptoService::secure_zero(wrapper_b.data(),
                                               wrapper_b.size());
    vault::crypto::CryptoService::secure_zero(comparison_image,
                                               kRecoveryImageSize);
    if (result != ESP_OK) {
        selection = {};
        vault::crypto::CryptoService::secure_zero(image, kRecoveryImageSize);
        vault::crypto::CryptoService::secure_zero(wrapper,
                                                   kRecoveryWrapperSize);
        vault::crypto::CryptoService::secure_zero(
            vault_key, vault::crypto::kAes256KeySize);
        if (result == ESP_ERR_NOT_FOUND) {
            result = ESP_ERR_INVALID_CRC;
        }
    }
    return result;
}

/**
 * @details Invalida primero el commit, escribe cabecera, imagen, wrapper y
 * reserva, relee y verifica todos los datos y publica el commit al final.
 */
esp_err_t RecoveryBackupStore::write_verified_slot(
    const RecoverySlotMetadata& metadata,
    const std::uint8_t backup_auth_key[vault::crypto::kSha256Size],
    const std::uint8_t* image,
    const std::uint8_t wrapper[kRecoveryWrapperSize],
    std::uint8_t* verification_image,
    const std::size_t verification_image_capacity) {
    if (verification_image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    const std::uint32_t base = first_block(metadata.slot);
    std::array<std::uint8_t, kRecoveryLogicalBlockSize> header{};
    std::array<std::uint8_t, kRecoveryLogicalBlockSize> block{};

    esp_err_t result = format_.encode_prepared_header(
        metadata, backup_auth_key, header.data(), header.size());
    if (result == ESP_OK) {
        result = blocks_.write_blocks(base + kRecoveryCommitBlockOffset, 1,
                                      block.data());
    }
    if (result == ESP_OK) {
        block.fill(0xA5);
        result = blocks_.read_blocks(base + kRecoveryCommitBlockOffset, 1,
                                     block.data());
        if (result == ESP_OK && !all_zero(block.data(), block.size())) {
            result = ESP_ERR_INVALID_CRC;
        }
    }
    if (result == ESP_OK) {
        result = blocks_.write_blocks(base, 1, header.data());
    }
    if (result == ESP_OK) {
        result = blocks_.write_blocks(base + kRecoveryImageBlockOffset,
                                      kRecoveryImageSize /
                                          kRecoveryLogicalBlockSize,
                                      image);
    }
    if (result == ESP_OK) {
        block.fill(0);
        std::copy_n(wrapper, kRecoveryWrapperSize, block.begin());
        result = blocks_.write_blocks(base + kWrapperBlockOffset, 1,
                                      block.data());
    }
    block.fill(0);
    for (std::uint32_t written = 0;
         result == ESP_OK && written < kReservedWholeBlockCount; ++written) {
        result = blocks_.write_blocks(base + kFirstReservedWholeBlock + written,
                                      1, block.data());
    }

    RecoverySlotMetadata decoded{};
    if (result == ESP_OK) {
        result = blocks_.read_blocks(base, 1, block.data());
    }
    if (result == ESP_OK) {
        result = format_.validate_prepared_header(
            block.data(), block.size(), backup_auth_key, decoded);
    }
    if (result == ESP_OK) {
        result = blocks_.read_blocks(base + kRecoveryImageBlockOffset,
                                     kRecoveryImageSize /
                                         kRecoveryLogicalBlockSize,
                                     verification_image);
    }
    std::array<std::uint8_t, kRecoveryWrapperSize> read_wrapper{};
    if (result == ESP_OK) {
        result = read_wrapper_and_reserved(metadata.slot, read_wrapper.data());
    }
    if (result == ESP_OK) {
        result = format_.verify_payloads(decoded, verification_image,
                                         kRecoveryImageSize,
                                         read_wrapper.data(),
                                         read_wrapper.size());
    }
    if (result == ESP_OK &&
        !vault::crypto::CryptoService::constant_time_equal(
            image, verification_image, kRecoveryImageSize)) {
        result = ESP_ERR_INVALID_CRC;
    }

    std::array<std::uint8_t, kRecoveryCommitSize> commit{};
    if (result == ESP_OK) {
        result = format_.encode_commit(decoded, block.data(), block.size(),
                                       commit.data(), commit.size());
    }
    if (result == ESP_OK) {
        result = blocks_.write_blocks(base + kRecoveryCommitBlockOffset, 1,
                                      commit.data());
    }
    if (result == ESP_OK) {
        commit.fill(0);
        result = blocks_.read_blocks(base + kRecoveryCommitBlockOffset, 1,
                                     commit.data());
    }
    if (result == ESP_OK) {
        result = format_.validate_commit(commit.data(), commit.size(), decoded,
                                         block.data(), block.size());
    }

    vault::crypto::CryptoService::secure_zero(header.data(), header.size());
    vault::crypto::CryptoService::secure_zero(block.data(), block.size());
    vault::crypto::CryptoService::secure_zero(read_wrapper.data(),
                                               read_wrapper.size());
    vault::crypto::CryptoService::secure_zero(commit.data(), commit.size());
    vault::crypto::CryptoService::secure_zero(verification_image,
                                               kRecoveryImageSize);
    return result;
}

/**
 * @details Compara la generacion autenticada del repositorio con las candidatas
 * existentes, rechaza regresiones y escribe solo en la ranura inactiva.
 */
esp_err_t RecoveryBackupStore::synchronize(
    const std::uint64_t authenticated_repository_generation,
    const RecoveryEnvelopeParameters& envelope,
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    const std::uint8_t* image,
    const std::size_t image_size,
    const std::uint8_t wrapper[kRecoveryWrapperSize],
    std::uint8_t* verification_image,
    const std::size_t verification_image_capacity,
    RecoveryBackupSyncResult& sync_result) {
    sync_result = {};
    if (authenticated_repository_generation == 0 || vault_key == nullptr ||
        image == nullptr || wrapper == nullptr || verification_image == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_size != kRecoveryImageSize ||
        verification_image_capacity < kRecoveryImageSize) {
        return ESP_ERR_INVALID_SIZE;
    }
    esp_err_t result = validate_media();
    std::array<std::uint8_t, vault::crypto::kSha256Size> backup_auth_key{};
    if (result == ESP_OK) {
        result = format_.derive_backup_auth_key(vault_key,
                                                backup_auth_key.data());
    }

    RecoverySlotMetadata requested{};
    requested.generation = authenticated_repository_generation;
    requested.envelope = envelope;
    if (result == ESP_OK) {
        result = crypto_.sha256(image, image_size,
                                requested.image_sha256.data());
    }
    if (result == ESP_OK) {
        result = crypto_.sha256(wrapper, kRecoveryWrapperSize,
                                requested.wrapper_sha256.data());
    }

    SlotCandidate a{};
    SlotCandidate b{};
    std::array<std::uint8_t, kRecoveryWrapperSize> read_wrapper{};
    if (result == ESP_OK) {
        const esp_err_t a_result = read_candidate(
            BackupSlot::A, backup_auth_key.data(), verification_image,
            verification_image_capacity, read_wrapper.data(), a);
        const esp_err_t b_result = read_candidate(
            BackupSlot::B, backup_auth_key.data(), verification_image,
            verification_image_capacity, read_wrapper.data(), b);
        if (a_result != ESP_OK && !invalid_candidate_result(a_result)) {
            result = a_result;
        }
        if (result == ESP_OK && b_result != ESP_OK &&
            !invalid_candidate_result(b_result)) {
            result = b_result;
        }
        const SlotCandidate* latest = nullptr;
        const esp_err_t selection_result =
            result == ESP_OK ? choose_latest(a, b, latest) : result;
        if (selection_result == ESP_ERR_INVALID_STATE) {
            result = selection_result;
        } else if (selection_result == ESP_OK && latest != nullptr) {
            if (requested.generation < latest->metadata.generation ||
                !same_identity(requested, latest->metadata)) {
                result = ESP_ERR_INVALID_STATE;
            } else if (requested.generation == latest->metadata.generation) {
                if (requested.image_sha256 != latest->metadata.image_sha256) {
                    result = ESP_ERR_INVALID_STATE;
                } else {
                    sync_result.metadata = latest->metadata;
                    result = ESP_OK;
                }
            } else {
                requested.slot = latest->metadata.slot == BackupSlot::A
                                     ? BackupSlot::B
                                     : BackupSlot::A;
                result = write_verified_slot(
                    requested, backup_auth_key.data(), image, wrapper,
                    verification_image, verification_image_capacity);
                if (result == ESP_OK) {
                    sync_result.written = true;
                    sync_result.metadata = requested;
                }
            }
        } else if (selection_result == ESP_ERR_NOT_FOUND) {
            requested.slot = BackupSlot::A;
            result = write_verified_slot(
                requested, backup_auth_key.data(), image, wrapper,
                verification_image, verification_image_capacity);
            if (result == ESP_OK) {
                sync_result.written = true;
                sync_result.metadata = requested;
            }
        } else {
            result = selection_result;
        }
    }

    vault::crypto::CryptoService::secure_zero(backup_auth_key.data(),
                                               backup_auth_key.size());
    vault::crypto::CryptoService::secure_zero(read_wrapper.data(),
                                               read_wrapper.size());
    vault::crypto::CryptoService::secure_zero(verification_image,
                                               kRecoveryImageSize);
    return result;
}

}  // namespace vault::backup
