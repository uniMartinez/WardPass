/**
 * @file authentication_service.hpp
 * @brief Credencial maestra, bloqueo, sesion y derivacion biometrica.
 * @ingroup authentication
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/crypto/crypto_service.hpp"
#include "vault/platform/clock.hpp"

namespace vault::auth {

/** @brief Adaptador opcional del contador fisico; no depende del calendario. */
class LockoutTimer {
public:
    virtual ~LockoutTimer() = default;
    virtual esp_err_t start(std::uint32_t duration_ms) = 0;
    // ESP_OK y remaining_ms=0 solo si existe una expiracion comprobada.
    virtual esp_err_t resume(std::uint32_t duration_ms, std::uint32_t& remaining_ms) = 0;
    virtual esp_err_t clear() = 0;
};

/** @brief Estados de la credencial maestra y del segundo factor. */
enum class State : std::uint8_t {
    Unconfigured,
    Locked,
    PasswordAccepted,
    AwaitingSecondFingerprintMatch,
    Unlocked,
    TimedLockout,
};

/**
 * @brief Controla la credencial maestra, la Vault key y el segundo factor.
 *
 * La Vault key solo permanece en RAM durante una sesion autorizada. lock()
 * borra el material pendiente y reinicia la identidad biometrica de la
 * secuencia.
 *
 * @security Las contrasenas y claves entregadas por el llamador siguen siendo
 * responsabilidad de ese llamador y deben borrarse despues de cada operacion.
 */
class AuthenticationService final {
public:
    static constexpr std::size_t kMaxPasswordSize = 128;
    static constexpr std::size_t kBiometricKeySize = vault::crypto::kAes256KeySize;
    static constexpr std::size_t kBiometricTemplateIdSize = 16;

    explicit AuthenticationService(
        vault::crypto::CryptoService& crypto,
        vault::platform::Clock& clock = vault::platform::system_clock());
    ~AuthenticationService();

    AuthenticationService(const AuthenticationService&) = delete;
    AuthenticationService& operator=(const AuthenticationService&) = delete;

    // Llamar antes de initialize(); el adaptador debe sobrevivir al servicio.
    void set_lockout_timer(LockoutTimer* timer) { lockout_timer_ = timer; }
    // Mantenimiento cooperativo; un fallo de guardado no modifica la autorizacion.
    void service_pending_writes();
    [[nodiscard]] bool persistence_pending() const { return persistence_pending_; }
    [[nodiscard]] esp_err_t persistence_result() const { return persistence_result_; }
    [[nodiscard]] esp_err_t timer_result() const { return timer_result_; }
    [[nodiscard]] bool credential_rejected() const { return credential_rejected_; }
    /** @brief Carga y valida la credencial persistente desde NVS. */
    [[nodiscard]] esp_err_t initialize();
    /** @return `true` si existe una credencial maestra valida. */
    [[nodiscard]] bool configured() const;
    /** @return Estado actual de autenticacion. */
    [[nodiscard]] State state() const;
    /** @return Contador PBKDF2 persistido para la credencial actual. */
    [[nodiscard]] std::uint32_t pbkdf2_iterations() const;

    /**
     * @brief Crea la primera credencial maestra y una Vault key aleatoria.
     * @pre El servicio se encuentra sin configurar.
     * @param password Contrasena no terminada necesariamente en NUL.
     * @param password_size Longitud exacta en bytes.
     * @return `ESP_OK` si la credencial quedo persistida y aceptada.
     */
    [[nodiscard]] esp_err_t create_master_password(const char* password,
                                                   std::size_t password_size);
    /**
     * @brief Crea una credencial local alrededor de una Vault key recuperada.
     * @pre Dispositivo sin credencial y respaldo externo ya autenticado.
     */
    [[nodiscard]] esp_err_t restore_master_password(
        const char* password,
        std::size_t password_size,
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize]);
    /** @brief Verifica la contrasena y deja el estado en PasswordAccepted. */
    [[nodiscard]] esp_err_t verify_master_password(const char* password,
                                                   std::size_t password_size);

    /** @brief Abre una ventana para dos coincidencias biometricas consecutivas. */
    [[nodiscard]] esp_err_t begin_fingerprint_verification();
    /** @brief Reinicia la ventana al cambiar de plantilla principal a respaldo. */
    [[nodiscard]] esp_err_t restart_fingerprint_verification();
    /** @brief Registra una coincidencia de la API biometrica heredada. */
    [[nodiscard]] esp_err_t submit_fingerprint_match(bool matched);
    /**
     * @brief Registra una coincidencia vinculada a una identidad FPT2.
     * @param matched Resultado del comando Match.
     * @param template_id Identidad autenticada de 16 bytes.
     * @return `ESP_ERR_NOT_FINISHED` tras la primera coincidencia y `ESP_OK`
     * tras la segunda coincidencia valida del mismo identificador.
     */
    [[nodiscard]] esp_err_t submit_fingerprint_match(
        bool matched,
        const std::uint8_t template_id[kBiometricTemplateIdSize]);

    [[nodiscard]] std::uint32_t failed_attempts() const;
    [[nodiscard]] std::uint32_t lockout_remaining_ms() const;
    /** @brief Copia la Vault key solamente en estado Unlocked. */
    [[nodiscard]] esp_err_t copy_vault_key(
        std::uint8_t output[vault::crypto::kAes256KeySize]) const;
    /** @brief Copia la Vault key durante una configuracion autenticada. */
    [[nodiscard]] esp_err_t copy_setup_vault_key(
        std::uint8_t output[vault::crypto::kAes256KeySize]) const;
    /**
     * @brief Deriva K_bio sin exponer la Vault key.
     * @pre Estado PasswordAccepted o AwaitingSecondFingerprintMatch.
     * @param output Buffer de kBiometricKeySize bytes que el llamador borrara.
     */
    [[nodiscard]] esp_err_t derive_biometric_key(
        std::uint8_t output[kBiometricKeySize]);

    /** @brief Bloquea la sesion y borra claves e identidad biometrica de RAM. */
    void lock();

private:
    struct SecurityRecord;

    [[nodiscard]] esp_err_t load_record();
    [[nodiscard]] esp_err_t save_record() const;
    [[nodiscard]] esp_err_t persist_record(const SecurityRecord& candidate) const;
    [[nodiscard]] esp_err_t configure_master_password(
        const char* password,
        std::size_t password_size,
        const std::uint8_t* restored_vault_key);
    [[nodiscard]] esp_err_t load_device_secret(
        std::array<std::uint8_t, vault::crypto::kSha256Size>& secret,
        bool create_if_missing);
    [[nodiscard]] esp_err_t derive_master_key(
        const char* password,
        std::size_t password_size,
        std::uint32_t iterations,
        std::uint8_t output[vault::crypto::kAes256KeySize]) const;
    [[nodiscard]] esp_err_t unwrap_vault_key(
        const std::uint8_t master_key[vault::crypto::kAes256KeySize],
        const std::uint8_t device_secret[vault::crypto::kSha256Size]);
    [[nodiscard]] esp_err_t persist_failed_attempts();
    void record_failure();
    void queue_failure_persistence();
    void reset_failures();
    void resume_lockout();
    void apply_lockout_from_failures();
    [[nodiscard]] bool lockout_active() const;

    vault::crypto::CryptoService& crypto_;
    vault::platform::Clock& clock_;
    SecurityRecord* record_{nullptr};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> pending_vault_key_{};
    State state_{State::Unconfigured};
    std::uint32_t failed_attempts_{0};
    std::uint8_t consecutive_fingerprint_matches_{0};
    std::array<std::uint8_t, kBiometricTemplateIdSize>
        fingerprint_template_id_{};
    bool has_fingerprint_template_id_{false};
    std::int64_t fingerprint_deadline_us_{0};
    std::int64_t lockout_deadline_us_{0};
    LockoutTimer* lockout_timer_{nullptr};
    bool persistence_pending_{false};
    bool credential_rejected_{false};
    esp_err_t persistence_result_{ESP_OK};
    esp_err_t timer_result_{ESP_OK};
    std::int64_t next_persistence_retry_us_{0};
};

}  // namespace vault::auth
