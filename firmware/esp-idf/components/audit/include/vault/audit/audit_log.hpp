#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include "esp_err.h"

namespace vault::audit {
// Valores 1..13 compatibles con el historial anterior.
enum class Event : std::uint8_t {
    Boot = 1, HardwareFailure, PasswordAccepted, AuthenticationFailure,
    SessionOpened, SessionLocked, AccountWritten, AccountDeleted, HidTyped,
    BackupCreated, BackupRestored, BiometricReset, MirrorRepaired,
    SecretRevealed, SensorPrepared, VaultMountFailed, LogReset, AccountEdited,
};
enum class Detail : std::uint16_t {
    None = 0, MasterPassword = 1, Fingerprint = 2,
    HidCombined = 10, HidUsername = 11, HidPassword = 12,
    AccountNormal = 20, AccountQuick = 21,
    BackupWritten = 30, BackupUnchanged = 31,
    // AccountEdited only: 0x100 | field mask (name/user/password/URL/note).
    AccountEditFields = 0x100,
};
struct WallTime {
    std::uint16_t year{};
    std::uint8_t month{}, day{}, hour{}, minute{}, second{};
};
struct Entry {
    std::uint64_t monotonic_ms{};
    std::uint32_t boot_number{};
    std::int32_t result{};
    std::uint16_t detail_code{};
    Event event{Event::Boot};
    bool time_valid{};
    WallTime time{};
};
enum class State { Unavailable, Ready, Pending, NeedsReset };

/** Registro no autenticado criptograficamente, de un solo llamador.
 * El CRC detecta alteraciones accidentales. No acepta texto ni secretos.
 * Los errores se conservan aparte del resultado de la operacion auditada.
 */
class AuditLog final {
public:
    static constexpr std::size_t kCapacity = 64;
    static constexpr std::size_t kEncodedSize = 24 + kCapacity * 32;
    using Clock = bool (*)(WallTime&);
    void set_clock(Clock clock) { clock_ = clock; }
    [[nodiscard]] esp_err_t initialize();
    [[nodiscard]] esp_err_t append(Event event, esp_err_t result = ESP_OK,
                                    std::uint16_t detail_code = 0);
    [[nodiscard]] esp_err_t flush();
    // Solo tras confirmacion explicita. Conserva ring legado; archiva ring_v2
    // incompatible en bad_v2 antes de sustituirlo. No pisa otro archivo malo.
    [[nodiscard]] esp_err_t reset_explicit();
    [[nodiscard]] std::size_t count() const { return count_; }
    [[nodiscard]] std::size_t pending_count() const;
    [[nodiscard]] std::size_t saved_count() const { return count_ - pending_count(); }
    [[nodiscard]] esp_err_t last_error() const { return last_error_; }
    [[nodiscard]] State state() const;
    [[nodiscard]] bool initialized() const { return initialized_; }
    [[nodiscard]] bool migrated() const { return migrated_; }
    [[nodiscard]] std::uint32_t overwritten_pending() const { return overwritten_pending_; }
    [[nodiscard]] esp_err_t read_newest(std::size_t offset, Entry& entry) const;
    [[nodiscard]] bool entry_pending(std::size_t offset) const;

private:
    [[nodiscard]] esp_err_t remember(esp_err_t result);
    [[nodiscard]] esp_err_t load_legacy(std::uint32_t handle);
    [[nodiscard]] esp_err_t archive_invalid(std::uint32_t handle);
    void encode(std::array<std::uint8_t, kEncodedSize>& out) const;
    [[nodiscard]] esp_err_t decode(const std::array<std::uint8_t, kEncodedSize>& in);
    std::array<Entry, kCapacity> entries_{};
    std::array<bool, kCapacity> dirty_{};
    std::uint16_t count_{}, next_{};
    std::uint32_t boot_number_{}, overwritten_pending_{};
    bool initialized_{}, needs_reset_{}, migrated_{};
    esp_err_t last_error_{ESP_ERR_INVALID_STATE};
    Clock clock_{};
};
[[nodiscard]] const char* event_name(Event event);
} // namespace vault::audit
