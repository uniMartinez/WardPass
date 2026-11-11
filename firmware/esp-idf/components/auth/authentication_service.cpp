/**
 * @file authentication_service.cpp
 * @brief Estado de autenticacion, derivacion y proteccion de la Vault key.
 */
#include "vault/auth/authentication_service.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <new>

#include "esp_hmac.h"
#include "esp_timer.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "vault/crypto/pbkdf2_policy.hpp"

namespace vault::auth {
namespace {

constexpr char kNamespace[] = "vault_auth";
constexpr char kRecordKey[] = "security";
constexpr char kFailureKey[] = "failures";
constexpr char kDevelopmentSecretKey[] = "dev_secret";
constexpr std::array<std::uint8_t, 4> kMagic{'G', 'A', 'U', 'T'};
constexpr std::uint16_t kVersion = 1;
constexpr std::size_t kSaltSize = 16;
constexpr std::uint32_t kMinimumIterations = 10'000;
constexpr std::uint32_t kMaximumIterations = 2'000'000;
constexpr std::int64_t kFingerprintWindowUs = 120'000'000;
constexpr std::int64_t kShortLockoutUs = 30'000'000;
constexpr std::int64_t kLongLockoutUs = 15LL * 60LL * 1'000'000LL;
constexpr std::array<std::uint8_t, 13> kVerifierLabel{
    'm', 'a', 's', 't', 'e', 'r', '-', 'c', 'h', 'e', 'c', 'k', '1'};
constexpr std::array<std::uint8_t, 13> kWrapInfo{
    'v', 'a', 'u', 'l', 't', '-', 'w', 'r', 'a', 'p', '-', 'v', '1'};
constexpr std::array<std::uint8_t, 24> kBiometricInfo{
    'v', 'a', 'u', 'l', 't', '/', 'f', 'p', 'm', '1', '0', 'a',
    '/', 't', 'e', 'm', 'p', 'l', 'a', 't', 'e', '/', 'v', '1'};

}  // namespace

struct AuthenticationService::SecurityRecord {
    std::array<std::uint8_t, 4> magic{};
    std::uint16_t version{};
    std::uint16_t reserved{};
    std::uint32_t pbkdf2_iterations{};
    std::array<std::uint8_t, kSaltSize> password_salt{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> verifier{};
    std::array<std::uint8_t, vault::crypto::kGcmNonceSize> wrap_nonce{};
    std::array<std::uint8_t,
               vault::crypto::kAes256KeySize + vault::crypto::kGcmTagSize>
        wrapped_vault_key{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> device_seed{};
};

AuthenticationService::AuthenticationService(vault::crypto::CryptoService& crypto,
                                             vault::platform::Clock& clock)
    : crypto_(crypto),
      clock_(clock),
      record_(new (std::nothrow) SecurityRecord{}) {}

AuthenticationService::~AuthenticationService() {
    lock();
    if (record_ != nullptr) {
        vault::crypto::CryptoService::secure_zero(record_, sizeof(*record_));
        delete record_;
        record_ = nullptr;
    }
}

/**
 * @details Distingue un dispositivo sin configurar de un registro invalido y
 * recupera tambien el contador persistente de fallos antes de aplicar bloqueo.
 */
esp_err_t AuthenticationService::initialize() {
    if (record_ == nullptr) {
        return ESP_ERR_NO_MEM;
    }
    esp_err_t result = load_record();
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        state_ = State::Unconfigured;
        return ESP_OK;
    }
    if (result != ESP_OK) {
        return result;
    }

    nvs_handle_t handle{};
    result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result == ESP_OK) {
        const esp_err_t failure_result =
            nvs_get_u32(handle, kFailureKey, &failed_attempts_);
        if (failure_result != ESP_OK && failure_result != ESP_ERR_NVS_NOT_FOUND) {
            result = failure_result;
        }
        nvs_close(handle);
    }
    if (result != ESP_OK) {
        return result;
    }
    state_ = State::Locked;
    resume_lockout();
    return ESP_OK;
}

bool AuthenticationService::configured() const {
    return record_ != nullptr && record_->magic == kMagic &&
           record_->version == kVersion;
}

State AuthenticationService::state() const {
    if (state_ == State::TimedLockout && !lockout_active()) {
        return State::Locked;
    }
    return state_;
}

std::uint32_t AuthenticationService::pbkdf2_iterations() const {
    return configured() ? record_->pbkdf2_iterations : 0;
}

esp_err_t AuthenticationService::create_master_password(
    const char* password,
    const std::size_t password_size) {
    return configure_master_password(password, password_size, nullptr);
}

esp_err_t AuthenticationService::restore_master_password(
    const char* password,
    const std::size_t password_size,
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) {
    if (vault_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    return configure_master_password(password, password_size, vault_key);
}

/**
 * @details Aplica la politica PBKDF2, crea sales y semillas, calcula el verificador y
 * envuelve la Vault key. El registro se guarda solo si todas las operaciones
 * criptograficas anteriores terminan correctamente.
 */
esp_err_t AuthenticationService::configure_master_password(
    const char* password,
    const std::size_t password_size,
    const std::uint8_t* restored_vault_key) {
    if (configured() || password == nullptr || password_size == 0 ||
        password_size > kMaxPasswordSize || record_ == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }

    SecurityRecord candidate{};
    candidate.magic = kMagic;
    candidate.version = kVersion;
    esp_err_t result = crypto_.random(candidate.password_salt.data(),
                                      candidate.password_salt.size());
    if (result == ESP_OK) {
        result = crypto_.random(candidate.device_seed.data(),
                                candidate.device_seed.size());
    }
    candidate.pbkdf2_iterations = vault::crypto::kProductPbkdf2Iterations;

    std::array<std::uint8_t, vault::crypto::kAes256KeySize> master_key{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> device_secret{};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> wrap_key{};
    if (result == ESP_OK) {
        *record_ = candidate;
        result = derive_master_key(password,
                                   password_size,
                                   record_->pbkdf2_iterations,
                                   master_key.data());
    }
    if (result == ESP_OK) {
        result = crypto_.hmac_sha256(master_key.data(),
                                     master_key.size(),
                                     kVerifierLabel.data(),
                                     kVerifierLabel.size(),
                                     record_->verifier.data());
    }
    if (result == ESP_OK) {
        result = load_device_secret(device_secret, true);
    }
    if (result == ESP_OK) {
        result = crypto_.hkdf_sha256(master_key.data(),
                                     master_key.size(),
                                     device_secret.data(),
                                     device_secret.size(),
                                     kWrapInfo.data(),
                                     kWrapInfo.size(),
                                     wrap_key.data(),
                                     wrap_key.size());
    }
    if (result == ESP_OK && restored_vault_key == nullptr) {
        result = crypto_.random(vault_key.data(), vault_key.size());
    } else if (result == ESP_OK) {
        std::memcpy(vault_key.data(), restored_vault_key, vault_key.size());
    }
    if (result == ESP_OK) {
        result = crypto_.random(record_->wrap_nonce.data(),
                                record_->wrap_nonce.size());
    }
    std::size_t wrapped_size = 0;
    if (result == ESP_OK) {
        result = crypto_.aes256_gcm_encrypt(wrap_key.data(),
                                            record_->wrap_nonce.data(),
                                            record_->magic.data(),
                                            record_->magic.size() + sizeof(record_->version),
                                            vault_key.data(),
                                            vault_key.size(),
                                            record_->wrapped_vault_key.data(),
                                            record_->wrapped_vault_key.size(),
                                            wrapped_size);
    }
    if (result == ESP_OK && wrapped_size != record_->wrapped_vault_key.size()) {
        result = ESP_ERR_INVALID_SIZE;
    }
    if (result == ESP_OK) {
        result = save_record();
    }
    if (result == ESP_OK) {
        std::memcpy(pending_vault_key_.data(), vault_key.data(), vault_key.size());
        reset_failures();
        state_ = State::PasswordAccepted;
    } else {
        *record_ = {};
        state_ = State::Unconfigured;
    }

    vault::crypto::CryptoService::secure_zero(master_key.data(), master_key.size());
    vault::crypto::CryptoService::secure_zero(device_secret.data(), device_secret.size());
    vault::crypto::CryptoService::secure_zero(vault_key.data(), vault_key.size());
    vault::crypto::CryptoService::secure_zero(wrap_key.data(), wrap_key.size());
    return result;
}

/**
 * @details Deriva la clave maestra con los parametros persistidos, compara el
 * verificador en tiempo constante y solo entonces desenvuelve la Vault key.
 */
esp_err_t AuthenticationService::verify_master_password(
    const char* password,
    const std::size_t password_size) {
    credential_rejected_ = false;
    service_pending_writes();
    if (!configured() || password == nullptr || password_size == 0 ||
        password_size > kMaxPasswordSize) {
        return ESP_ERR_INVALID_ARG;
    }
    if (lockout_active()) {
        state_ = State::TimedLockout;
        return ESP_ERR_TIMEOUT;
    }

    std::array<std::uint8_t, vault::crypto::kAes256KeySize> master_key{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> verifier{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> device_secret{};
    esp_err_t result = derive_master_key(password,
                                         password_size,
                                         record_->pbkdf2_iterations,
                                         master_key.data());
    if (result == ESP_OK) {
        result = crypto_.hmac_sha256(master_key.data(),
                                     master_key.size(),
                                     kVerifierLabel.data(),
                                     kVerifierLabel.size(),
                                     verifier.data());
    }
    if (result == ESP_OK &&
        !vault::crypto::CryptoService::constant_time_equal(
            verifier.data(), record_->verifier.data(), verifier.size())) {
        credential_rejected_ = true;
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        result = load_device_secret(device_secret, false);
    }
    if (result == ESP_OK) {
        result = unwrap_vault_key(master_key.data(), device_secret.data());
    }
    if (result == ESP_OK) {
        state_ = State::PasswordAccepted;
        consecutive_fingerprint_matches_ = 0;
    } else {
        if (credential_rejected_) record_failure();
        lock();
    }

    vault::crypto::CryptoService::secure_zero(master_key.data(), master_key.size());
    vault::crypto::CryptoService::secure_zero(verifier.data(), verifier.size());
    vault::crypto::CryptoService::secure_zero(device_secret.data(), device_secret.size());
    return result;
}

esp_err_t AuthenticationService::begin_fingerprint_verification() {
    if (state_ != State::PasswordAccepted) {
        return ESP_ERR_INVALID_STATE;
    }
    consecutive_fingerprint_matches_ = 0;
    has_fingerprint_template_id_ = false;
    vault::crypto::CryptoService::secure_zero(fingerprint_template_id_.data(),
                                               fingerprint_template_id_.size());
    fingerprint_deadline_us_ = clock_.now_us() + kFingerprintWindowUs;
    state_ = State::AwaitingSecondFingerprintMatch;
    return ESP_OK;
}

esp_err_t AuthenticationService::restart_fingerprint_verification() {
    if (state_ != State::AwaitingSecondFingerprintMatch) {
        return ESP_ERR_INVALID_STATE;
    }
    consecutive_fingerprint_matches_ = 0;
    has_fingerprint_template_id_ = false;
    vault::crypto::CryptoService::secure_zero(fingerprint_template_id_.data(),
                                               fingerprint_template_id_.size());
    fingerprint_deadline_us_ = clock_.now_us() + kFingerprintWindowUs;
    return ESP_OK;
}

esp_err_t AuthenticationService::submit_fingerprint_match(const bool matched) {
    if (state_ != State::AwaitingSecondFingerprintMatch) {
        return ESP_ERR_INVALID_STATE;
    }
    if (clock_.now_us() > fingerprint_deadline_us_) {
        has_fingerprint_template_id_ = false;
        vault::crypto::CryptoService::secure_zero(
            fingerprint_template_id_.data(), fingerprint_template_id_.size());
        lock();
        return ESP_ERR_TIMEOUT;
    }
    if (!matched) {
        has_fingerprint_template_id_ = false;
        vault::crypto::CryptoService::secure_zero(
            fingerprint_template_id_.data(), fingerprint_template_id_.size());
        record_failure();
        lock();
        return ESP_ERR_INVALID_STATE;
    }

    consecutive_fingerprint_matches_++;
    if (consecutive_fingerprint_matches_ < 2) {
        return ESP_ERR_NOT_FINISHED;
    }
    has_fingerprint_template_id_ = false;
    vault::crypto::CryptoService::secure_zero(fingerprint_template_id_.data(),
                                               fingerprint_template_id_.size());
    state_ = State::Unlocked;
    reset_failures();
    return ESP_OK;
}

esp_err_t AuthenticationService::submit_fingerprint_match(
    const bool matched,
    const std::uint8_t template_id[kBiometricTemplateIdSize]) {
    if (!matched) {
        return submit_fingerprint_match(false);
    }
    if (state_ != State::AwaitingSecondFingerprintMatch) {
        return ESP_ERR_INVALID_STATE;
    }
    if (template_id == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (clock_.now_us() > fingerprint_deadline_us_) {
        return submit_fingerprint_match(true);
    }
    if (!has_fingerprint_template_id_) {
        std::memcpy(fingerprint_template_id_.data(),
                    template_id,
                    fingerprint_template_id_.size());
        has_fingerprint_template_id_ = true;
        consecutive_fingerprint_matches_ = 1;
        return ESP_ERR_NOT_FINISHED;
    }
    if (!vault::crypto::CryptoService::constant_time_equal(
            fingerprint_template_id_.data(),
            template_id,
            fingerprint_template_id_.size())) {
        consecutive_fingerprint_matches_ = 0;
        has_fingerprint_template_id_ = false;
        vault::crypto::CryptoService::secure_zero(
            fingerprint_template_id_.data(), fingerprint_template_id_.size());
        return ESP_ERR_INVALID_STATE;
    }

    consecutive_fingerprint_matches_ = 2;
    has_fingerprint_template_id_ = false;
    vault::crypto::CryptoService::secure_zero(fingerprint_template_id_.data(),
                                               fingerprint_template_id_.size());
    state_ = State::Unlocked;
    reset_failures();
    return ESP_OK;
}

std::uint32_t AuthenticationService::failed_attempts() const {
    return failed_attempts_;
}

std::uint32_t AuthenticationService::lockout_remaining_ms() const {
    if (!lockout_active()) {
        return 0;
    }
    const std::int64_t remaining = lockout_deadline_us_ - clock_.now_us();
    return remaining > 0 ? static_cast<std::uint32_t>((remaining + 999) / 1000) : 0;
}

esp_err_t AuthenticationService::copy_vault_key(
    std::uint8_t output[vault::crypto::kAes256KeySize]) const {
    if (output == nullptr || state_ != State::Unlocked) {
        return ESP_ERR_INVALID_STATE;
    }
    std::memcpy(output, pending_vault_key_.data(), pending_vault_key_.size());
    return ESP_OK;
}

esp_err_t AuthenticationService::copy_setup_vault_key(
    std::uint8_t output[vault::crypto::kAes256KeySize]) const {
    if (output == nullptr ||
        (state_ != State::PasswordAccepted && state_ != State::Unlocked)) {
        return ESP_ERR_INVALID_STATE;
    }
    std::memcpy(output, pending_vault_key_.data(), pending_vault_key_.size());
    return ESP_OK;
}

esp_err_t AuthenticationService::derive_biometric_key(
    std::uint8_t output[kBiometricKeySize]) {
    if (output == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    vault::crypto::CryptoService::secure_zero(output, kBiometricKeySize);
    if (state_ != State::PasswordAccepted &&
        state_ != State::AwaitingSecondFingerprintMatch) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, vault::crypto::kSha256Size> device_secret{};
    esp_err_t result = load_device_secret(device_secret, false);
    if (result == ESP_OK) {
        result = crypto_.hkdf_sha256(pending_vault_key_.data(),
                                     pending_vault_key_.size(),
                                     device_secret.data(),
                                     device_secret.size(),
                                     kBiometricInfo.data(),
                                     kBiometricInfo.size(),
                                     output,
                                     kBiometricKeySize);
    }
    vault::crypto::CryptoService::secure_zero(device_secret.data(),
                                               device_secret.size());
    if (result != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(output, kBiometricKeySize);
    }
    return result;
}

/**
 * @details Invalida la ventana biometrica y borra de RAM la Vault key y todo el
 * material de sesion conservado por el servicio.
 */
void AuthenticationService::lock() {
    vault::crypto::CryptoService::secure_zero(pending_vault_key_.data(),
                                               pending_vault_key_.size());
    consecutive_fingerprint_matches_ = 0;
    has_fingerprint_template_id_ = false;
    vault::crypto::CryptoService::secure_zero(fingerprint_template_id_.data(),
                                               fingerprint_template_id_.size());
    fingerprint_deadline_us_ = 0;
    if (configured()) {
        state_ = lockout_active() ? State::TimedLockout : State::Locked;
    } else {
        state_ = State::Unconfigured;
    }
}

esp_err_t AuthenticationService::load_record() {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result != ESP_OK) {
        return result;
    }
    std::size_t size = sizeof(*record_);
    result = nvs_get_blob(handle, kRecordKey, record_, &size);
    nvs_close(handle);
    if (result == ESP_OK &&
        (size != sizeof(*record_) || record_->magic != kMagic ||
         record_->version != kVersion ||
          record_->pbkdf2_iterations < kMinimumIterations ||
          record_->pbkdf2_iterations > kMaximumIterations)) {
        return ESP_ERR_INVALID_CRC;
    }
    return result;
}

esp_err_t AuthenticationService::save_record() const {
    return persist_record(*record_);
}

esp_err_t AuthenticationService::persist_record(const SecurityRecord& candidate) const {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_blob(handle, kRecordKey, &candidate, sizeof(candidate));
    }
    if (result == ESP_OK) {
        result = nvs_commit(handle);
    }
    if (handle != 0) nvs_close(handle);
    // Reabrir para comprobar el blob confirmado, no la copia del handle de escritura.
    if (result == ESP_OK) {
        SecurityRecord check{};
        std::size_t size = sizeof(check);
        result = nvs_open(kNamespace, NVS_READONLY, &handle);
        if (result == ESP_OK) {
            result = nvs_get_blob(handle, kRecordKey, &check, &size);
            nvs_close(handle);
        }
        if (result == ESP_OK && (size != sizeof(check) ||
            !vault::crypto::CryptoService::constant_time_equal(
                reinterpret_cast<const std::uint8_t*>(&check),
                reinterpret_cast<const std::uint8_t*>(&candidate), sizeof(check)))) {
            result = ESP_ERR_INVALID_CRC;
        }
        vault::crypto::CryptoService::secure_zero(&check, sizeof(check));
    }
    return result;
}

esp_err_t AuthenticationService::load_device_secret(
    std::array<std::uint8_t, vault::crypto::kSha256Size>& secret,
    const bool create_if_missing) {
#if CONFIG_VAULT_DEVICE_SECRET_EFUSE_HMAC_PRODUCTION
    // KEY0 debe haberse provisionado manualmente con propósito HMAC_UP. El
    // firmware no contiene ninguna llamada de programación de eFuses.
    return esp_hmac_calculate(HMAC_KEY0,
                              record_->device_seed.data(),
                              record_->device_seed.size(),
                              secret.data());
#else
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace,
                                create_if_missing ? NVS_READWRITE : NVS_READONLY,
                                &handle);
    if (result != ESP_OK) {
        return result;
    }
    std::size_t size = secret.size();
    result = nvs_get_blob(handle, kDevelopmentSecretKey, secret.data(), &size);
    if (result == ESP_ERR_NVS_NOT_FOUND && create_if_missing) {
        result = crypto_.random(secret.data(), secret.size());
        if (result == ESP_OK) {
            result = nvs_set_blob(handle,
                                  kDevelopmentSecretKey,
                                  secret.data(),
                                  secret.size());
        }
        if (result == ESP_OK) {
            result = nvs_commit(handle);
        }
    }
    nvs_close(handle);
    return result == ESP_OK && size == secret.size() ? ESP_OK : result;
#endif
}

esp_err_t AuthenticationService::derive_master_key(
    const char* password,
    const std::size_t password_size,
    const std::uint32_t iterations,
    std::uint8_t output[vault::crypto::kAes256KeySize]) const {
    return crypto_.pbkdf2_sha256(
        reinterpret_cast<const std::uint8_t*>(password),
        password_size,
        record_->password_salt.data(),
        record_->password_salt.size(),
        iterations,
        output,
        vault::crypto::kAes256KeySize);
}

esp_err_t AuthenticationService::unwrap_vault_key(
    const std::uint8_t master_key[vault::crypto::kAes256KeySize],
    const std::uint8_t device_secret[vault::crypto::kSha256Size]) {
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> wrap_key{};
    esp_err_t result = crypto_.hkdf_sha256(master_key,
                                           vault::crypto::kAes256KeySize,
                                           device_secret,
                                           vault::crypto::kSha256Size,
                                           kWrapInfo.data(),
                                           kWrapInfo.size(),
                                           wrap_key.data(),
                                           wrap_key.size());
    std::size_t plaintext_size = 0;
    if (result == ESP_OK) {
        result = crypto_.aes256_gcm_decrypt(
            wrap_key.data(),
            record_->wrap_nonce.data(),
            record_->magic.data(),
            record_->magic.size() + sizeof(record_->version),
            record_->wrapped_vault_key.data(),
            record_->wrapped_vault_key.size(),
            pending_vault_key_.data(),
            pending_vault_key_.size(),
            plaintext_size);
    }
    vault::crypto::CryptoService::secure_zero(wrap_key.data(), wrap_key.size());
    if (result != ESP_OK || plaintext_size != pending_vault_key_.size()) {
        vault::crypto::CryptoService::secure_zero(pending_vault_key_.data(),
                                                   pending_vault_key_.size());
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }
    return ESP_OK;
}

esp_err_t AuthenticationService::persist_failed_attempts() {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u32(handle, kFailureKey, failed_attempts_);
    }
    if (result == ESP_OK) {
        result = nvs_commit(handle);
    }
    if (handle != 0) {
        nvs_close(handle);
    }
    return result;
}

void AuthenticationService::record_failure() {
    if (failed_attempts_ != UINT32_MAX) {
        failed_attempts_++;
    }
    apply_lockout_from_failures();
    queue_failure_persistence();
}

void AuthenticationService::queue_failure_persistence() {
    // Un unico propietario (bucle del producto). El reintento siempre usa el valor actual.
    persistence_pending_ = true;
    next_persistence_retry_us_ = 0;
    service_pending_writes();
}

void AuthenticationService::service_pending_writes() {
    if (!persistence_pending_ || clock_.now_us() < next_persistence_retry_us_) return;
    persistence_result_ = persist_failed_attempts();
    persistence_pending_ = persistence_result_ != ESP_OK;
    next_persistence_retry_us_ = clock_.now_us() + 1'000'000;
}

void AuthenticationService::reset_failures() {
    failed_attempts_ = 0;
    lockout_deadline_us_ = 0;
    if (lockout_timer_ != nullptr) timer_result_ = lockout_timer_->clear();
    queue_failure_persistence();
}

void AuthenticationService::resume_lockout() {
    const std::uint32_t duration = failed_attempts_ >= 10 ? 900'000 :
                                   failed_attempts_ >= 5 ? 30'000 : 0;
    if (duration == 0) return;
    std::uint32_t remaining = duration;
    timer_result_ = lockout_timer_ != nullptr
        ? lockout_timer_->resume(duration, remaining) : ESP_ERR_NOT_SUPPORTED;
    if (timer_result_ != ESP_OK || remaining > duration) {
        remaining = duration;
        if (lockout_timer_ != nullptr) timer_result_ = lockout_timer_->start(duration);
    }
    lockout_deadline_us_ = clock_.now_us() + static_cast<std::int64_t>(remaining) * 1000;
    state_ = remaining == 0 ? State::Locked : State::TimedLockout;
}

void AuthenticationService::apply_lockout_from_failures() {
    const std::int64_t now = clock_.now_us();
    if (failed_attempts_ >= 10) {
        lockout_deadline_us_ = now + kLongLockoutUs;
        state_ = State::TimedLockout;
    } else if (failed_attempts_ >= 5) {
        lockout_deadline_us_ = now + kShortLockoutUs;
        state_ = State::TimedLockout;
    }
    if (failed_attempts_ >= 5 && lockout_timer_ != nullptr) {
        timer_result_ = lockout_timer_->start(failed_attempts_ >= 10 ? 900'000 : 30'000);
    }
}

bool AuthenticationService::lockout_active() const {
    return lockout_deadline_us_ > clock_.now_us();
}

}  // namespace vault::auth
