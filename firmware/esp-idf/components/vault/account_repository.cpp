/**
 * @file account_repository.cpp
 * @brief Repositorio autenticado y replicado de cuentas.
 * @details Mantiene indices A/B y dos slots por cuenta en cada EEPROM, con
 * reparacion de copias y exportacion de instantaneas autenticadas.
 */
#include "vault/repository/account_repository.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace vault::repository {
namespace {

constexpr std::array<std::uint8_t, 4> kIndexMagic{'G', 'I', 'D', 'X'};
constexpr std::array<std::uint8_t, 4> kRecordMagic{'G', 'R', 'E', 'C'};
constexpr std::uint16_t kFormatVersion = 1;
constexpr std::size_t kIndexAuthenticatedSize = 480;
constexpr std::size_t kIndexMacOffset = 480;
constexpr std::size_t kIndexActiveOffset = 32;
constexpr std::size_t kIndexOccupiedOffset = 36;
constexpr std::size_t kIndexGenerationsOffset = 40;
constexpr std::size_t kRecordHeaderSize = 20;
constexpr std::size_t kRecordNonceOffset = 20;
constexpr std::size_t kRecordCipherOffset = 32;
constexpr std::size_t kRecordCipherAndTagSize = sizeof(Account) +
                                                vault::crypto::kGcmTagSize;

constexpr std::array<std::uint8_t, 19> kIndexKeyInfo{
    'v', 'a', 'u', 'l', 't', '-', 'i', 'n', 'd', 'e', 'x', '-', 'h', 'm', 'a', 'c', '-', 'v', '1'};

void put_u16(std::uint8_t* output, const std::uint16_t value) {
    output[0] = static_cast<std::uint8_t>(value);
    output[1] = static_cast<std::uint8_t>(value >> 8);
}

void put_u32(std::uint8_t* output, const std::uint32_t value) {
    for (std::size_t index = 0; index < 4; ++index) {
        output[index] = static_cast<std::uint8_t>(value >> (index * 8));
    }
}

void put_u64(std::uint8_t* output, const std::uint64_t value) {
    for (std::size_t index = 0; index < 8; ++index) {
        output[index] = static_cast<std::uint8_t>(value >> (index * 8));
    }
}

std::uint16_t get_u16(const std::uint8_t* input) {
    return static_cast<std::uint16_t>(input[0]) |
           static_cast<std::uint16_t>(input[1] << 8);
}

std::uint32_t get_u32(const std::uint8_t* input) {
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        value |= static_cast<std::uint32_t>(input[index]) << (index * 8);
    }
    return value;
}

std::uint64_t get_u64(const std::uint8_t* input) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < 8; ++index) {
        value |= static_cast<std::uint64_t>(input[index]) << (index * 8);
    }
    return value;
}

std::uint8_t population_count(std::uint32_t value) {
    std::uint8_t count = 0;
    while (value != 0) {
        count = static_cast<std::uint8_t>(count + (value & 1U));
        value >>= 1;
    }
    return count;
}

std::uint16_t index_address(const std::uint64_t generation) {
    return (generation & 1U) == 0U ? vault::storage::eeprom_map::kIndexA
                                   : vault::storage::eeprom_map::kIndexB;
}

vault::storage::EepromCopy other_copy(const vault::storage::EepromCopy copy) {
    return copy == vault::storage::EepromCopy::Primary
               ? vault::storage::EepromCopy::Backup
               : vault::storage::EepromCopy::Primary;
}

bool copy_present(const vault::storage::EepromHealth health,
                  const vault::storage::EepromCopy copy) {
    return copy == vault::storage::EepromCopy::Primary ? health.primary_present
                                                       : health.backup_present;
}

}  // namespace

AccountRepository::AccountRepository(vault::storage::EepromPair& eeproms,
                                     vault::crypto::CryptoService& crypto)
    : eeproms_(eeproms), crypto_(crypto) {}

AccountRepository::~AccountRepository() {
    unmount();
}

/**
 * @details Deriva las claves internas, crea un indice vacio y escribe copias
 * verificadas antes de permitir el montaje inicial.
 */
esp_err_t AccountRepository::format_new(
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) {
    if (!eeproms_.health().both_present()) {
        return ESP_ERR_NOT_FOUND;
    }
    esp_err_t result = load_key(vault_key);
    if (result != ESP_OK) {
        return result;
    }

    IndexState initial{};
    initial.generation = 1;
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
    result = encode_index(initial, raw);
    if (result != ESP_OK) {
        unmount();
        return result;
    }

    result = eeproms_.enable_writes(vault::storage::EepromCopy::Backup);
    if (result == ESP_OK) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Primary);
    }
    if (result == ESP_OK) {
        result = write_verified_index(vault::storage::EepromCopy::Primary,
                                      initial,
                                      raw);
    }
    if (result == ESP_OK) {
        result = write_verified_index(vault::storage::EepromCopy::Backup,
                                      initial,
                                      raw);
    }
    eeproms_.protect_all();
    if (result != ESP_OK) {
        unmount();
        return result;
    }

    index_ = initial;
    mounted_ = true;
    synchronized_ = true;
    return ESP_OK;
}

/**
 * @details Selecciona el indice autenticado de mayor generacion, reconstruye el
 * estado de ocupacion y repara copias rezagadas cuando es posible.
 */
esp_err_t AccountRepository::mount(
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) {
    mount_repairs_ = 0;
    esp_err_t result = load_key(vault_key);
    if (result != ESP_OK) {
        return result;
    }

    SelectedIndex selected{};
    result = select_latest_index(selected);
    if (result != ESP_OK) {
        unmount();
        return result;
    }
    index_ = selected.state;
    mounted_ = true;
    result = repair_stale_copies(selected);
    if (result != ESP_OK) {
        synchronized_ = false;
        if (!eeproms_.health().any_present()) {
            unmount();
            return result;
        }
    }
    return ESP_OK;
}

void AccountRepository::unmount() {
    eeproms_.protect_all();
    vault::crypto::CryptoService::secure_zero(vault_key_.data(), vault_key_.size());
    vault::crypto::CryptoService::secure_zero(index_key_.data(), index_key_.size());
    index_ = {};
    mounted_ = false;
    synchronized_ = false;
    degraded_write_confirmed_ = false;
}

bool AccountRepository::mounted() const {
    return mounted_;
}

std::size_t AccountRepository::count() const {
    return mounted_ ? index_.account_count : 0;
}

bool AccountRepository::occupied(const std::size_t account_index) const {
    return mounted_ && account_index < kMaxAccounts &&
           (index_.occupied_slots & (1UL << account_index)) != 0;
}

RepositoryHealth AccountRepository::health() const {
    const auto health = eeproms_.health();
    return {health.primary_present,
            health.backup_present,
            synchronized_,
            degraded_write_confirmed_};
}

RepositoryVerificationDiagnostic
AccountRepository::last_verification_diagnostic() const {
    return verification_diagnostic_;
}

esp_err_t AccountRepository::confirm_degraded_writes() {
    const auto current = eeproms_.health();
    if (!current.any_present()) {
        return ESP_ERR_NOT_FOUND;
    }
    if (current.both_present()) {
        return ESP_ERR_INVALID_STATE;
    }
    degraded_write_confirmed_ = true;
    return ESP_OK;
}

esp_err_t AccountRepository::read(const std::size_t account_index,
                                  Account& account) const {
    if (!mounted_ || account_index >= kMaxAccounts || !occupied(account_index)) {
        return ESP_ERR_NOT_FOUND;
    }
    const auto health = eeproms_.health();
    const vault::storage::EepromCopy copy =
        health.primary_present ? vault::storage::EepromCopy::Primary
                               : vault::storage::EepromCopy::Backup;
    const std::size_t slot = (index_.active_slots >> account_index) & 1U;
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
    const esp_err_t result = eeproms_.read(
        copy,
        vault::storage::eeprom_map::record_address(account_index, slot),
        raw.data(),
        raw.size());
    if (result != ESP_OK) {
        return result;
    }
    return open_record(raw,
                       account_index,
                       index_.record_generations[account_index],
                       account);
}

/**
 * @details Escribe el nuevo registro en el slot alterno, lo relee y autentica y
 * solo despues publica una generacion nueva del indice.
 */
esp_err_t AccountRepository::write(const std::size_t account_index,
                                   const Account& account) {
    if (!mounted_ || account_index >= kMaxAccounts) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!writes_allowed()) {
        return ESP_ERR_INVALID_STATE;
    }

    const bool existed = occupied(account_index);
    const std::size_t active = (index_.active_slots >> account_index) & 1U;
    const std::size_t target_slot = existed ? (active ^ 1U) : 0U;
    const std::uint64_t record_generation =
        index_.record_generations[account_index] + 1;

    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> record{};
    esp_err_t result = make_record(account_index,
                                   target_slot,
                                   record_generation,
                                   account,
                                   record);
    if (result != ESP_OK) {
        return result;
    }

    const auto memory_health = eeproms_.health();
    if (memory_health.primary_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Primary);
    }
    if (result == ESP_OK && memory_health.backup_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Backup);
    }
    if (result == ESP_OK && memory_health.primary_present) {
        result = write_verified_record(vault::storage::EepromCopy::Primary,
                                       account_index,
                                       target_slot,
                                       record);
    }
    if (result == ESP_OK && memory_health.backup_present) {
        result = write_verified_record(vault::storage::EepromCopy::Backup,
                                       account_index,
                                       target_slot,
                                       record);
    }

    IndexState next = index_;
    next.generation++;
    next.record_generations[account_index] = record_generation;
    if (target_slot != 0) {
        next.active_slots |= (1UL << account_index);
    } else {
        next.active_slots &= ~(1UL << account_index);
    }
    next.occupied_slots |= (1UL << account_index);
    if (!existed) {
        next.account_count++;
    }

    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> index_raw{};
    if (result == ESP_OK) {
        result = encode_index(next, index_raw);
    }
    if (result == ESP_OK) {
        result = commit_index(next, index_raw);
    }
    eeproms_.protect_all();
    if (result == ESP_OK) {
        index_ = next;
        synchronized_ = memory_health.both_present();
    }
    vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    return result;
}

esp_err_t AccountRepository::erase(const std::size_t account_index) {
    if (!mounted_ || account_index >= kMaxAccounts || !occupied(account_index)) {
        return ESP_ERR_NOT_FOUND;
    }
    if (!writes_allowed()) {
        return ESP_ERR_INVALID_STATE;
    }

    const auto memory_health = eeproms_.health();
    esp_err_t result = ESP_OK;
    if (memory_health.primary_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Primary);
    }
    if (result == ESP_OK && memory_health.backup_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Backup);
    }

    IndexState next = index_;
    next.generation++;
    next.occupied_slots &= ~(1UL << account_index);
    next.active_slots &= ~(1UL << account_index);
    next.account_count--;
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
    if (result == ESP_OK) {
        result = encode_index(next, raw);
    }
    if (result == ESP_OK) {
        result = commit_index(next, raw);
    }
    eeproms_.protect_all();
    if (result == ESP_OK) {
        index_ = next;
        synchronized_ = memory_health.both_present();
    }
    return result;
}

esp_err_t AccountRepository::export_all(
    std::array<Account, kMaxAccounts>& accounts,
    std::uint32_t& occupied_mask) const {
    if (!mounted_) {
        return ESP_ERR_INVALID_STATE;
    }
    accounts = {};
    occupied_mask = index_.occupied_slots;
    for (std::size_t account = 0; account < kMaxAccounts; ++account) {
        if ((occupied_mask & (1UL << account)) == 0) {
            continue;
        }
        const esp_err_t result = read(account, accounts[account]);
        if (result != ESP_OK) {
            vault::crypto::CryptoService::secure_zero(accounts.data(),
                                                       sizeof(accounts));
            occupied_mask = 0;
            return result;
        }
    }
    return ESP_OK;
}

esp_err_t AccountRepository::replace_all(
    const std::array<Account, kMaxAccounts>& accounts,
    const std::uint32_t occupied_mask) {
    constexpr std::uint32_t valid_mask = (1UL << kMaxAccounts) - 1U;
    if (!mounted_ || (occupied_mask & ~valid_mask) != 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!writes_allowed()) {
        return ESP_ERR_INVALID_STATE;
    }

    const auto memory_health = eeproms_.health();
    esp_err_t result = ESP_OK;
    if (memory_health.primary_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Primary);
    }
    if (result == ESP_OK && memory_health.backup_present) {
        result = eeproms_.enable_writes(vault::storage::EepromCopy::Backup);
    }

    IndexState next = index_;
    next.generation++;
    next.occupied_slots = occupied_mask;
    next.active_slots = 0;
    next.account_count = population_count(occupied_mask);

    // Todos los registros se preparan en slots inactivos. Ningún índice se
    // confirma hasta que ambas copias disponibles hayan sido releídas y
    // autenticadas, de modo que una restauración interrumpida conserva el
    // índice anterior completo.
    for (std::size_t account = 0;
         result == ESP_OK && account < kMaxAccounts;
         ++account) {
        if ((occupied_mask & (1UL << account)) == 0) {
            next.record_generations[account] = 0;
            continue;
        }
        const bool existed = occupied(account);
        const std::size_t old_slot = (index_.active_slots >> account) & 1U;
        const std::size_t target_slot = existed ? (old_slot ^ 1U) : 0U;
        const std::uint64_t generation = index_.record_generations[account] + 1;
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> record{};
        result = make_record(account,
                             target_slot,
                             generation,
                             accounts[account],
                             record);
        if (result == ESP_OK && memory_health.primary_present) {
            result = write_verified_record(vault::storage::EepromCopy::Primary,
                                           account,
                                           target_slot,
                                           record);
        }
        if (result == ESP_OK && memory_health.backup_present) {
            result = write_verified_record(vault::storage::EepromCopy::Backup,
                                           account,
                                           target_slot,
                                           record);
        }
        vault::crypto::CryptoService::secure_zero(record.data(), record.size());
        if (target_slot != 0) {
            next.active_slots |= (1UL << account);
        }
        next.record_generations[account] = generation;
    }

    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> index_raw{};
    if (result == ESP_OK) {
        result = encode_index(next, index_raw);
    }
    if (result == ESP_OK) {
        result = commit_index(next, index_raw);
    }
    eeproms_.protect_all();
    if (result == ESP_OK) {
        index_ = next;
        synchronized_ = memory_health.both_present();
    }
    return result;
}

esp_err_t AccountRepository::load_key(
    const std::uint8_t key[vault::crypto::kAes256KeySize]) {
    if (key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::memcpy(vault_key_.data(), key, vault_key_.size());
    const esp_err_t result = crypto_.hkdf_sha256(vault_key_.data(),
                                                 vault_key_.size(),
                                                 nullptr,
                                                 0,
                                                 kIndexKeyInfo.data(),
                                                 kIndexKeyInfo.size(),
                                                 index_key_.data(),
                                                 index_key_.size());
    if (result != ESP_OK) {
        unmount();
    }
    return result;
}

esp_err_t AccountRepository::select_latest_index(SelectedIndex& selected) const {
    if (!eeproms_.health().any_present()) {
        return ESP_ERR_NOT_FOUND;
    }
    for (const vault::storage::EepromCopy copy : {
             vault::storage::EepromCopy::Primary,
             vault::storage::EepromCopy::Backup}) {
        if (!copy_present(eeproms_.health(), copy)) {
            continue;
        }
        for (const std::uint16_t address : {
                 vault::storage::eeprom_map::kIndexA,
                 vault::storage::eeprom_map::kIndexB}) {
            std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
            if (eeproms_.read(copy, address, raw.data(), raw.size()) != ESP_OK) {
                continue;
            }
            IndexState candidate{};
            if (verify_and_decode_index(raw, candidate) &&
                (!selected.valid || candidate.generation > selected.state.generation)) {
                selected.valid = true;
                selected.source = copy;
                selected.raw = raw;
                selected.state = candidate;
            }
        }
    }
    return selected.valid ? ESP_OK : ESP_ERR_INVALID_CRC;
}

bool AccountRepository::verify_and_decode_index(
    const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw,
    IndexState& state) const {
    if (!std::equal(kIndexMagic.begin(), kIndexMagic.end(), raw.begin()) ||
        get_u16(raw.data() + 4) != kFormatVersion ||
        get_u16(raw.data() + 6) != raw.size()) {
        return false;
    }
    std::array<std::uint8_t, vault::crypto::kSha256Size> expected{};
    if (crypto_.hmac_sha256(index_key_.data(),
                            index_key_.size(),
                            raw.data(),
                            kIndexAuthenticatedSize,
                            expected.data()) != ESP_OK) {
        return false;
    }
    const bool authentic = vault::crypto::CryptoService::constant_time_equal(
        expected.data(), raw.data() + kIndexMacOffset, expected.size());
    vault::crypto::CryptoService::secure_zero(expected.data(), expected.size());
    if (!authentic) {
        return false;
    }

    state.generation = get_u64(raw.data() + 8);
    state.account_count = raw[16];
    state.active_slots = get_u32(raw.data() + kIndexActiveOffset);
    state.occupied_slots = get_u32(raw.data() + kIndexOccupiedOffset);
    constexpr std::uint32_t valid_mask = (1UL << kMaxAccounts) - 1U;
    if ((state.active_slots & ~valid_mask) != 0 ||
        (state.occupied_slots & ~valid_mask) != 0 ||
        population_count(state.occupied_slots) != state.account_count ||
        state.generation == 0) {
        return false;
    }
    for (std::size_t account = 0; account < kMaxAccounts; ++account) {
        state.record_generations[account] = get_u64(
            raw.data() + kIndexGenerationsOffset + account * sizeof(std::uint64_t));
        if ((state.occupied_slots & (1UL << account)) != 0 &&
            state.record_generations[account] == 0) {
            return false;
        }
    }
    return true;
}

esp_err_t AccountRepository::encode_index(
    const IndexState& state,
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) const {
    raw.fill(0);
    std::copy(kIndexMagic.begin(), kIndexMagic.end(), raw.begin());
    put_u16(raw.data() + 4, kFormatVersion);
    put_u16(raw.data() + 6, raw.size());
    put_u64(raw.data() + 8, state.generation);
    raw[16] = state.account_count;
    put_u32(raw.data() + kIndexActiveOffset, state.active_slots);
    put_u32(raw.data() + kIndexOccupiedOffset, state.occupied_slots);
    for (std::size_t account = 0; account < kMaxAccounts; ++account) {
        put_u64(raw.data() + kIndexGenerationsOffset + account * sizeof(std::uint64_t),
                state.record_generations[account]);
    }
    return crypto_.hmac_sha256(index_key_.data(),
                               index_key_.size(),
                               raw.data(),
                               kIndexAuthenticatedSize,
                               raw.data() + kIndexMacOffset);
}

esp_err_t AccountRepository::write_verified_index(
    const vault::storage::EepromCopy copy,
    const IndexState& state,
    const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) {
    const std::uint16_t address = index_address(state.generation);
    verification_diagnostic_ = {};
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> before{};
    const bool before_valid =
        eeproms_.read(copy, address, before.data(), before.size()) == ESP_OK;
    esp_err_t result = eeproms_.write(copy, address, raw.data(), raw.size());
    if (result != ESP_OK) {
        return result;
    }
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> check{};
    result = eeproms_.read(copy, address, check.data(), check.size());
    if (result != ESP_OK) {
        return result;
    }

    verification_diagnostic_.available = true;
    verification_diagnostic_.before_valid = before_valid;
    verification_diagnostic_.readback_unchanged =
        before_valid && check == before;
    verification_diagnostic_.header_matches =
        std::equal(raw.begin(), raw.begin() + 8, check.begin());
    verification_diagnostic_.all_ff =
        std::all_of(check.begin(), check.end(),
                    [](const std::uint8_t value) { return value == 0xFF; });
    verification_diagnostic_.all_zero =
        std::all_of(check.begin(), check.end(),
                    [](const std::uint8_t value) { return value == 0; });
    if (check != raw) {
        for (std::size_t offset = 0; offset < check.size(); ++offset) {
            if (check[offset] != raw[offset]) {
                verification_diagnostic_.first_mismatch =
                    static_cast<std::uint16_t>(offset);
                break;
            }
        }
        return ESP_ERR_INVALID_CRC;
    }
    IndexState decoded{};
    verification_diagnostic_.decoded =
        verify_and_decode_index(check, decoded) &&
        decoded.generation == state.generation;
    return verification_diagnostic_.decoded ? ESP_OK : ESP_ERR_INVALID_CRC;
}

esp_err_t AccountRepository::write_verified_record(
    const vault::storage::EepromCopy copy,
    const std::size_t account_index,
    const std::size_t slot,
    const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) {
    const std::uint16_t address =
        vault::storage::eeprom_map::record_address(account_index, slot);
    esp_err_t result = eeproms_.write(copy, address, raw.data(), raw.size());
    if (result != ESP_OK) {
        return result;
    }
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> check{};
    result = eeproms_.read(copy, address, check.data(), check.size());
    if (result != ESP_OK || check != raw) {
        return result == ESP_OK ? ESP_ERR_INVALID_CRC : result;
    }
    Account plaintext{};
    result = open_record(check, account_index, get_u64(raw.data() + 8), plaintext);
    vault::crypto::CryptoService::secure_zero(&plaintext, sizeof(plaintext));
    return result;
}

esp_err_t AccountRepository::make_record(
    const std::size_t account_index,
    const std::size_t slot,
    const std::uint64_t generation,
    const Account& account,
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) const {
    if (account_index >= kMaxAccounts || slot > 1 || generation == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    raw.fill(0);
    std::copy(kRecordMagic.begin(), kRecordMagic.end(), raw.begin());
    put_u16(raw.data() + 4, kFormatVersion);
    raw[6] = static_cast<std::uint8_t>(account_index);
    raw[7] = static_cast<std::uint8_t>(slot);
    put_u64(raw.data() + 8, generation);
    put_u16(raw.data() + 16, sizeof(Account));
    put_u16(raw.data() + 18, 0);
    esp_err_t result = crypto_.random(raw.data() + kRecordNonceOffset,
                                      vault::crypto::kGcmNonceSize);
    if (result != ESP_OK) {
        return result;
    }
    std::size_t encrypted_size = 0;
    result = crypto_.aes256_gcm_encrypt(vault_key_.data(),
                                        raw.data() + kRecordNonceOffset,
                                        raw.data(),
                                        kRecordHeaderSize,
                                        reinterpret_cast<const std::uint8_t*>(&account),
                                        sizeof(Account),
                                        raw.data() + kRecordCipherOffset,
                                        kRecordCipherAndTagSize,
                                        encrypted_size);
    return result == ESP_OK && encrypted_size == kRecordCipherAndTagSize
               ? ESP_OK
               : (result == ESP_OK ? ESP_ERR_INVALID_SIZE : result);
}

esp_err_t AccountRepository::open_record(
    const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw,
    const std::size_t expected_account,
    const std::uint64_t expected_generation,
    Account& account) const {
    if (!std::equal(kRecordMagic.begin(), kRecordMagic.end(), raw.begin()) ||
        get_u16(raw.data() + 4) != kFormatVersion ||
        raw[6] != expected_account ||
        get_u64(raw.data() + 8) != expected_generation ||
        get_u16(raw.data() + 16) != sizeof(Account)) {
        return ESP_ERR_INVALID_CRC;
    }
    std::size_t plaintext_size = 0;
    const esp_err_t result = crypto_.aes256_gcm_decrypt(
        vault_key_.data(),
        raw.data() + kRecordNonceOffset,
        raw.data(),
        kRecordHeaderSize,
        raw.data() + kRecordCipherOffset,
        kRecordCipherAndTagSize,
        reinterpret_cast<std::uint8_t*>(&account),
        sizeof(Account),
        plaintext_size);
    if (result != ESP_OK || plaintext_size != sizeof(Account)) {
        vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }
    return ESP_OK;
}

esp_err_t AccountRepository::commit_index(
    const IndexState& state,
    const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) {
    const auto memory_health = eeproms_.health();
    esp_err_t result = ESP_OK;
    // El respaldo se confirma antes que la principal. Tras un corte, mount()
    // elegirá siempre la generación autenticada más alta de las cuatro copias.
    if (memory_health.backup_present) {
        result = write_verified_index(vault::storage::EepromCopy::Backup,
                                      state,
                                      raw);
    }
    if (result == ESP_OK && memory_health.primary_present) {
        result = write_verified_index(vault::storage::EepromCopy::Primary,
                                      state,
                                      raw);
    }
    return result;
}

esp_err_t AccountRepository::repair_stale_copies(const SelectedIndex& selected) {
    const auto memory_health = eeproms_.health();
    if (!memory_health.both_present()) {
        synchronized_ = false;
        return ESP_OK;
    }

    for (const vault::storage::EepromCopy copy : {
             vault::storage::EepromCopy::Primary,
             vault::storage::EepromCopy::Backup}) {
        std::uint64_t generation = 0;
        const esp_err_t generation_result = best_generation_for_copy(copy, generation);
        if (generation_result != ESP_OK || generation < selected.state.generation) {
            const vault::storage::EepromCopy source =
                copy == selected.source ? other_copy(copy) : selected.source;
            const esp_err_t result = synchronize_copy(copy, source, selected);
            if (result != ESP_OK) {
                synchronized_ = false;
                return result;
            }
            mount_repairs_ |= copy == vault::storage::EepromCopy::Primary ? 1U : 2U;
        }
    }
    synchronized_ = true;
    return ESP_OK;
}

esp_err_t AccountRepository::synchronize_copy(
    const vault::storage::EepromCopy target,
    const vault::storage::EepromCopy source,
    const SelectedIndex& selected) {
    esp_err_t result = eeproms_.enable_writes(target);
    for (std::size_t account = 0;
         result == ESP_OK && account < kMaxAccounts;
         ++account) {
        if ((selected.state.occupied_slots & (1UL << account)) == 0) {
            continue;
        }
        const std::size_t slot = (selected.state.active_slots >> account) & 1U;
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> record{};
        result = eeproms_.read(
            source,
            vault::storage::eeprom_map::record_address(account, slot),
            record.data(),
            record.size());
        if (result == ESP_OK) {
            Account check{};
            result = open_record(record,
                                 account,
                                 selected.state.record_generations[account],
                                 check);
            vault::crypto::CryptoService::secure_zero(&check, sizeof(check));
        }
        if (result == ESP_OK) {
            result = write_verified_record(target, account, slot, record);
        }
        vault::crypto::CryptoService::secure_zero(record.data(), record.size());
    }
    if (result == ESP_OK) {
        result = write_verified_index(target, selected.state, selected.raw);
    }
    static_cast<void>(eeproms_.protect(target));
    return result;
}

esp_err_t AccountRepository::best_generation_for_copy(
    const vault::storage::EepromCopy copy,
    std::uint64_t& generation) const {
    generation = 0;
    bool valid = false;
    for (const std::uint16_t address : {
             vault::storage::eeprom_map::kIndexA,
             vault::storage::eeprom_map::kIndexB}) {
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
        if (eeproms_.read(copy, address, raw.data(), raw.size()) != ESP_OK) {
            continue;
        }
        IndexState state{};
        if (verify_and_decode_index(raw, state) && (!valid || state.generation > generation)) {
            generation = state.generation;
            valid = true;
        }
    }
    return valid ? ESP_OK : ESP_ERR_INVALID_CRC;
}

esp_err_t AccountRepository::validate_snapshot_image(
    const std::uint8_t* const image,
    const std::size_t image_size,
    std::uint64_t& generation) const {
    generation = 0;
    if (image == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (image_size != vault::storage::Eeprom24lc512Pair::kCapacity) {
        return ESP_ERR_INVALID_SIZE;
    }

    bool selected = false;
    IndexState selected_state{};
    std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>
        selected_raw{};
    for (const std::uint16_t address : {
             vault::storage::eeprom_map::kIndexA,
             vault::storage::eeprom_map::kIndexB}) {
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
        std::copy_n(image + address, raw.size(), raw.begin());
        IndexState state{};
        if (!verify_and_decode_index(raw, state)) {
            continue;
        }
        if (selected && state.generation == selected_state.generation &&
            raw != selected_raw) {
            return ESP_ERR_INVALID_STATE;
        }
        if (!selected || state.generation > selected_state.generation) {
            selected = true;
            selected_state = state;
            selected_raw = raw;
        }
    }
    if (!selected) {
        return ESP_ERR_INVALID_CRC;
    }

    for (std::size_t account = 0; account < kMaxAccounts; ++account) {
        if ((selected_state.occupied_slots & (1UL << account)) == 0) {
            continue;
        }
        const std::size_t slot =
            (selected_state.active_slots >> account) & 1U;
        const std::uint16_t address =
            vault::storage::eeprom_map::record_address(account, slot);
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
        std::copy_n(image + address, raw.size(), raw.begin());
        Account plaintext{};
        const esp_err_t result = open_record(
            raw, account, selected_state.record_generations[account],
            plaintext);
        vault::crypto::CryptoService::secure_zero(&plaintext,
                                                   sizeof(plaintext));
        vault::crypto::CryptoService::secure_zero(raw.data(), raw.size());
        if (result != ESP_OK) {
            return result;
        }
    }
    generation = selected_state.generation;
    vault::crypto::CryptoService::secure_zero(selected_raw.data(),
                                               selected_raw.size());
    return ESP_OK;
}

esp_err_t AccountRepository::export_authenticated_snapshot(
    std::uint8_t* const output,
    const std::size_t output_capacity,
    std::uint8_t* const comparison_buffer,
    const std::size_t comparison_capacity,
    RepositorySnapshotSelection& selection) const {
    selection = {};
    constexpr std::size_t capacity =
        vault::storage::Eeprom24lc512Pair::kCapacity;
    if (!mounted_ || output == nullptr || comparison_buffer == nullptr ||
        output == comparison_buffer) {
        return ESP_ERR_INVALID_STATE;
    }
    if (output_capacity < capacity || comparison_capacity < capacity) {
        return ESP_ERR_INVALID_SIZE;
    }

    bool primary_valid = false;
    bool backup_valid = false;
    std::uint64_t primary_generation = 0;
    std::uint64_t backup_generation = 0;
    const auto memory_health = eeproms_.health();

    if (memory_health.primary_present &&
        eeproms_.read(vault::storage::EepromCopy::Primary, 0, output,
                      capacity) == ESP_OK) {
        primary_valid = validate_snapshot_image(
                            output, capacity, primary_generation) == ESP_OK;
    }
    if (memory_health.backup_present &&
        eeproms_.read(vault::storage::EepromCopy::Backup, 0,
                      comparison_buffer, capacity) == ESP_OK) {
        backup_valid = validate_snapshot_image(
                           comparison_buffer, capacity,
                           backup_generation) == ESP_OK;
    }

    if (!primary_valid && !backup_valid) {
        vault::crypto::CryptoService::secure_zero(output, capacity);
        vault::crypto::CryptoService::secure_zero(comparison_buffer, capacity);
        return ESP_ERR_INVALID_CRC;
    }
    if (primary_valid && backup_valid &&
        primary_generation == backup_generation &&
        !vault::crypto::CryptoService::constant_time_equal(
            output, comparison_buffer, capacity)) {
        vault::crypto::CryptoService::secure_zero(output, capacity);
        vault::crypto::CryptoService::secure_zero(comparison_buffer, capacity);
        return ESP_ERR_INVALID_STATE;
    }

    if (!primary_valid ||
        (backup_valid && backup_generation > primary_generation)) {
        std::memcpy(output, comparison_buffer, capacity);
        selection.authenticated_generation = backup_generation;
        selection.source = vault::storage::EepromCopy::Backup;
    } else {
        selection.authenticated_generation = primary_generation;
        selection.source = vault::storage::EepromCopy::Primary;
    }
    vault::crypto::CryptoService::secure_zero(comparison_buffer, capacity);
    return ESP_OK;
}

/**
 * @details Valida estructura, autenticadores y coherencia generacional de la
 * imagen completa antes de reemplazar y verificar ambas copias EEPROM.
 */
esp_err_t AccountRepository::restore_authenticated_snapshot(
    const std::uint8_t* const image,
    const std::size_t image_size,
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
    std::uint8_t* const verification_block,
    const std::size_t verification_block_capacity) {
    restore_stage_ = "EEPROM ARGUMENTOS";
    constexpr std::size_t capacity =
        vault::storage::Eeprom24lc512Pair::kCapacity;
    constexpr std::size_t block_size =
        vault::storage::eeprom_map::kBlockSize;
    if (mounted_ || image == nullptr || vault_key == nullptr ||
        verification_block == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    if (image_size != capacity || verification_block_capacity < block_size) {
        return ESP_ERR_INVALID_SIZE;
    }
    const std::uintptr_t image_begin =
        reinterpret_cast<std::uintptr_t>(image);
    const std::uintptr_t image_end = image_begin + image_size;
    const std::uintptr_t verification_begin =
        reinterpret_cast<std::uintptr_t>(verification_block);
    const std::uintptr_t verification_end =
        verification_begin + verification_block_capacity;
    if (verification_begin < image_end && verification_end > image_begin) {
        return ESP_ERR_INVALID_STATE;
    }
    restore_stage_ = "EEPROM PRESENCIA";
    if (!eeproms_.health().both_present()) {
        return ESP_ERR_NOT_FOUND;
    }

    restore_stage_ = "EEPROM CARGAR CLAVE";
    esp_err_t result = load_key(vault_key);
    std::uint64_t generation = 0;
    if (result == ESP_OK) {
        restore_stage_ = "VALIDAR IMAGEN EEPROM";
        result = validate_snapshot_image(image, image_size, generation);
    }
    if (result != ESP_OK) {
        unmount();
        return result;
    }

    const std::uint16_t active_index = index_address(generation);
    const std::uint16_t inactive_index =
        active_index == vault::storage::eeprom_map::kIndexA
            ? vault::storage::eeprom_map::kIndexB
            : vault::storage::eeprom_map::kIndexA;
    for (const vault::storage::EepromCopy copy : {
             vault::storage::EepromCopy::Backup,
             vault::storage::EepromCopy::Primary}) {
        const bool primary = copy == vault::storage::EepromCopy::Primary;
        restore_stage_ = primary ? "EEPROM A HABILITAR" : "EEPROM B HABILITAR";
        result = eeproms_.enable_writes(copy);
        if (result == ESP_OK) {
            restore_stage_ = primary ? "EEPROM A REGISTROS" : "EEPROM B REGISTROS";
            result = eeproms_.write(
                copy, vault::storage::eeprom_map::kRecords,
                image + vault::storage::eeprom_map::kRecords,
                capacity - vault::storage::eeprom_map::kRecords);
        }
        if (result == ESP_OK) {
            restore_stage_ = primary ? "EEPROM A INDICE INAC" : "EEPROM B INDICE INAC";
            result = eeproms_.write(copy, inactive_index,
                                    image + inactive_index, block_size);
        }
        if (result == ESP_OK) {
            restore_stage_ = primary ? "EEPROM A INDICE ACT" : "EEPROM B INDICE ACT";
            result = eeproms_.write(copy, active_index,
                                    image + active_index, block_size);
        }
        const esp_err_t protect_result = eeproms_.protect(copy);
        if (result == ESP_OK) {
            restore_stage_ = primary ? "EEPROM A PROTEGER" : "EEPROM B PROTEGER";
            result = protect_result;
        }

        for (std::size_t offset = 0; result == ESP_OK && offset < capacity;
             offset += block_size) {
            restore_stage_ = primary ? "EEPROM A RELECTURA" : "EEPROM B RELECTURA";
            result = eeproms_.read(copy, static_cast<std::uint16_t>(offset),
                                   verification_block, block_size);
            if (result == ESP_OK &&
                !vault::crypto::CryptoService::constant_time_equal(
                    verification_block, image + offset, block_size)) {
                result = ESP_ERR_INVALID_CRC;
            }
        }
        vault::crypto::CryptoService::secure_zero(verification_block,
                                                   block_size);
        if (result != ESP_OK) {
            unmount();
            return result;
        }
    }

    restore_stage_ = "EEPROM MONTAR";
    unmount();
    return mount(vault_key);
}

bool AccountRepository::writes_allowed() const {
    const auto memory_health = eeproms_.health();
    return memory_health.both_present() ||
           (memory_health.any_present() && degraded_write_confirmed_);
}

}  // namespace vault::repository
