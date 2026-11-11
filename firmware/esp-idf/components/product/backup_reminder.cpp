#include "vault/product/backup_reminder.hpp"

#include <algorithm>
#include <limits>
#include "nvs.h"

namespace vault::product {
namespace {
constexpr char kNamespace[] = "vault_product";
constexpr char kKey[] = "backup_notice";
constexpr std::uint32_t kMagic = 0x314D5242;  // BRM1, little endian.

std::uint64_t get(const std::uint8_t* p, std::size_t size) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < size; ++i) value |= std::uint64_t{p[i]} << (i * 8);
    return value;
}
void put(std::uint8_t* p, std::uint64_t value, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) p[i] = (value >> (i * 8)) & 0xFF;
}
std::uint32_t crc32(const std::uint8_t* p, std::size_t size) {
    std::uint32_t crc = 0xFFFFFFFF;
    for (std::size_t i = 0; i < size; ++i) {
        crc ^= p[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}
}  // namespace

esp_err_t BackupReminder::decode(
    const std::array<std::uint8_t, kEncodedSize>& raw, State& state) {
    const auto version = get(raw.data() + 4, 2);
    if (get(raw.data(), 4) != kMagic || (version != 1 && version != 2) ||
        get(raw.data() + 6, 2) != kEncodedSize || raw[12] > 1 ||
        raw[14] > (version == 2 ? 1 : 0) || raw[15] != 0 ||
        get(raw.data() + 56, 4) != 0)
        return ESP_ERR_INVALID_STATE;
    if (get(raw.data() + 60, 4) != crc32(raw.data(), 60))
        return ESP_ERR_INVALID_CRC;
    state.count = get(raw.data() + 8, 4);
    state.intent = raw[12] != 0;
    state.editing = raw[14] != 0;
    state.slot = raw[13];
    state.generation = get(raw.data() + 16, 8);
    std::copy_n(raw.begin() + 24, kIdentitySize, state.identity.begin());
    if ((state.intent && (state.slot >= 31 || state.generation == 0 ||
                          state.generation == UINT64_MAX)) ||
        (!state.intent && (state.editing || state.slot != 0xFF || state.generation != 0)))
        return ESP_ERR_INVALID_STATE;
    return ESP_OK;
}

esp_err_t BackupReminder::save(const State& state) {
    std::array<std::uint8_t, kEncodedSize> raw{};
    put(raw.data(), kMagic, 4);
    put(raw.data() + 4, 2, 2);  // v1 remains readable; v2 adds the edit intent.
    put(raw.data() + 6, kEncodedSize, 2);
    put(raw.data() + 8, state.count, 4);
    raw[12] = state.intent ? 1 : 0;
    raw[13] = state.slot;
    raw[14] = state.editing ? 1 : 0;
    put(raw.data() + 16, state.generation, 8);
    std::copy(state.identity.begin(), state.identity.end(), raw.begin() + 24);
    put(raw.data() + 60, crc32(raw.data(), 60), 4);
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) result = nvs_set_blob(handle, kKey, raw.data(), raw.size());
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    error_ = result;
    ready_ = result == ESP_OK;
    if (result == ESP_OK) state_ = state;
    return result;
}

esp_err_t BackupReminder::load(const std::uint8_t identity[kIdentitySize],
                               const std::uint64_t generation,
                               const std::uint32_t occupied) {
    ready_ = false;
    bound_ = false;
    error_ = ESP_ERR_INVALID_ARG;
    if (identity == nullptr || generation == 0 || (occupied & 0x80000000U))
        return error_;
    std::copy_n(identity, kIdentitySize, identity_.begin());
    bound_ = true;
    state_ = {};
    std::array<std::uint8_t, kEncodedSize> raw{};
    std::size_t size = raw.size();
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result == ESP_OK) result = nvs_get_blob(handle, kKey, raw.data(), &size);
    if (handle != 0) nvs_close(handle);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        State fresh{};
        fresh.identity = identity_;
        return save(fresh);  // First installation starts at zero, no retroactive count.
    }
    if (result == ESP_OK && size != raw.size()) result = ESP_ERR_INVALID_SIZE;
    if (result == ESP_OK) result = decode(raw, state_);
    if (result != ESP_OK) return error_ = result;  // Preserve invalid evidence.
    if (state_.identity != identity_) {
        State fresh{};
        fresh.identity = identity_;
        return save(fresh);  // A different authenticated vault starts a new counter.
    }
    ready_ = true;
    error_ = ESP_OK;
    return reconcile(generation, occupied);
}

esp_err_t BackupReminder::reconcile(const std::uint64_t generation,
                                    const std::uint32_t occupied) {
    if (!ready_) return error_;
    if (!state_.intent) return ESP_OK;
    const bool exists = (occupied & (std::uint32_t{1} << state_.slot)) != 0;
    State next = state_;
    if (generation == state_.generation && exists == state_.editing) {
        // Creation/edit never published: cancel intent without incrementing.
    } else if (generation == state_.generation + 1 && exists) {
        if (next.count != std::numeric_limits<std::uint32_t>::max()) ++next.count;
    } else {
        ready_ = false;
        return error_ = ESP_ERR_INVALID_STATE;  // Do not guess or discard an intent.
    }
    next.intent = false;
    next.editing = false;
    next.slot = 0xFF;
    next.generation = 0;
    return save(next);
}

esp_err_t BackupReminder::begin_creation(const std::uint64_t generation,
                                         const std::size_t free_slot) {
    if (!ready_) return error_;
    if (state_.intent || generation == 0 || generation == UINT64_MAX || free_slot >= 31)
        return ESP_ERR_INVALID_STATE;
    State next = state_;
    next.intent = true;
    next.editing = false;
    next.slot = free_slot;
    next.generation = generation;
    return save(next);
}

esp_err_t BackupReminder::finish_creation(const std::uint64_t generation,
                                          const std::uint32_t occupied) {
    if (!ready_) return error_;
    if (!state_.intent || state_.editing || generation != state_.generation + 1 ||
        (occupied & (std::uint32_t{1} << state_.slot)) == 0)
        return error_ = ESP_ERR_INVALID_STATE;
    return reconcile(generation, occupied);
}

esp_err_t BackupReminder::begin_edit(const std::uint64_t generation,
                                     const std::size_t occupied_slot) {
    if (!ready_) return error_;
    if (state_.intent || generation == 0 || generation == UINT64_MAX || occupied_slot >= 31)
        return ESP_ERR_INVALID_STATE;
    State next = state_;
    next.intent = true;
    next.editing = true;
    next.slot = occupied_slot;
    next.generation = generation;
    return save(next);
}

esp_err_t BackupReminder::finish_edit(const std::uint64_t generation,
                                      const std::uint32_t occupied) {
    if (!ready_) return error_;
    if (!state_.intent || !state_.editing || generation != state_.generation + 1 ||
        (occupied & (std::uint32_t{1} << state_.slot)) == 0)
        return error_ = ESP_ERR_INVALID_STATE;
    return reconcile(generation, occupied);
}

esp_err_t BackupReminder::backup_verified() {
    if (!bound_) return ESP_ERR_INVALID_STATE;
    State fresh{};
    fresh.identity = identity_;
    return save(fresh);
}
}  // namespace vault::product
