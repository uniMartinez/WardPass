#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include "esp_err.h"

namespace vault::product {

/** Persistent advisory state. No account data or keys are stored here.
 * A write-ahead intent joins a creation or edit to its authenticated repository
 * generation, so a reset before the counter commit can be reconciled once.
 */
class BackupReminder final {
public:
    static constexpr std::uint32_t kThreshold = 5;
    static constexpr std::size_t kIdentitySize = 32;
    static constexpr std::size_t kEncodedSize = 64;

    [[nodiscard]] esp_err_t load(const std::uint8_t identity[kIdentitySize],
                                std::uint64_t generation,
                                std::uint32_t occupied);
    [[nodiscard]] esp_err_t begin_creation(std::uint64_t generation,
                                          std::size_t free_slot);
    [[nodiscard]] esp_err_t finish_creation(std::uint64_t generation,
                                           std::uint32_t occupied);
    [[nodiscard]] esp_err_t begin_edit(std::uint64_t generation,
                                      std::size_t occupied_slot);
    [[nodiscard]] esp_err_t finish_edit(std::uint64_t generation,
                                       std::uint32_t occupied);
    /** Call only after an explicit, verified backup of the current snapshot. */
    [[nodiscard]] esp_err_t backup_verified();
    [[nodiscard]] std::uint32_t count() const { return state_.count; }
    [[nodiscard]] bool pending() const { return error_ != ESP_OK || count() >= kThreshold; }
    [[nodiscard]] esp_err_t error() const { return error_; }

private:
    struct State {
        std::array<std::uint8_t, kIdentitySize> identity{};
        std::uint64_t generation{};
        std::uint32_t count{};
        bool intent{};
        bool editing{};
        std::uint8_t slot{0xFF};
    };
    [[nodiscard]] esp_err_t save(const State& state);
    [[nodiscard]] esp_err_t reconcile(std::uint64_t generation,
                                      std::uint32_t occupied);
    [[nodiscard]] static esp_err_t decode(
        const std::array<std::uint8_t, kEncodedSize>& raw, State& state);
    State state_{};
    std::array<std::uint8_t, kIdentitySize> identity_{};
    bool bound_{false};
    bool ready_{false};
    esp_err_t error_{ESP_ERR_INVALID_STATE};
};
}  // namespace vault::product
