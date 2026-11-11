/**
 * @file biometric_authentication_service.cpp
 * @brief Verificacion externa contra plantillas persistidas principal y backup.
 */
#include "vault/biometric/biometric_authentication_service.hpp"

#include <array>

#include "vault/crypto/crypto_service.hpp"

namespace vault::biometric {
namespace {

using vault::fingerprint::BufferMatchResult;
using vault::fingerprint::CharacterBuffer;
using vault::fingerprint::Fpm10a;
using vault::fingerprint::Fpm10aSystemParameters;

bool profile_matches(const SensorProfile& stored,
                     const Fpm10aSystemParameters& current) {
    return stored.system_id == current.system_id &&
           stored.capacity == current.capacity &&
           stored.security_level == current.security_level &&
           stored.packet_length_code == current.packet_length_code &&
           stored.baud_factor == current.baud_factor;
}

}  // namespace

BiometricAuthenticationService::BiometricAuthenticationService(
    vault::auth::AuthenticationService& authentication,
    Fpm10a& fingerprint,
    BiometricTemplateStore& store)
    : authentication_(authentication), fingerprint_(fingerprint), store_(store) {}

/**
 * @details Intenta el rol principal y, si no existe o no coincide, puede pasar
 * al respaldo. Cada error que impide continuar bloquea el servicio superior.
 */
esp_err_t BiometricAuthenticationService::authenticate(
    ExternalAuthenticationResult& authentication_result,
    const AuthenticationStageCallback progress,
    void* const progress_context) {
    authentication_result = {};
    first_capture_started_ = false;
    cancelled_ = false;
    rejected_ = false;
    if (authentication_.state() != vault::auth::State::PasswordAccepted ||
        !fingerprint_.ready() || !fingerprint_.external_session_ready() ||
        !store_.ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    RecordMetadata selected{};
    TemplateRole selected_role = TemplateRole::Primary;
    esp_err_t result = load_reference(selected_role, selected);
    if (result == ESP_ERR_NOT_FOUND) {
        selected_role = TemplateRole::Backup;
        if (!notify(progress,
                    progress_context,
                    AuthenticationStage::SwitchingToBackup,
                    selected_role)) {
            authentication_.lock();
            return ESP_ERR_INVALID_STATE;
        }
        result = load_reference(selected_role, selected);
    }
    if (result != ESP_OK) {
        authentication_.lock();
        return result;
    }

    result = authentication_.begin_fingerprint_verification();
    if (result != ESP_OK) {
        authentication_.lock();
        return result;
    }
    result = attempt_loaded_reference(selected_role,
                                      selected,
                                      authentication_result,
                                      progress,
                                      progress_context);
    if (result == ESP_OK) {
        return ESP_OK;
    }
    if (result != ESP_ERR_NOT_FOUND || selected_role == TemplateRole::Backup) {
        if (result == ESP_ERR_NOT_FOUND) {
            rejected_ = true;
            result = authentication_.submit_fingerprint_match(false);
        } else {
            authentication_.lock();
        }
        return result;
    }

    if (!notify(progress,
                progress_context,
                AuthenticationStage::SwitchingToBackup,
                TemplateRole::Backup)) {
        authentication_.lock();
        return ESP_ERR_INVALID_STATE;
    }
    RecordMetadata backup{};
    result = load_reference(TemplateRole::Backup, backup);
    if (result != ESP_OK) {
        if (result == ESP_ERR_NOT_FOUND) {
            rejected_ = true;
            return authentication_.submit_fingerprint_match(false);
        }
        authentication_.lock();
        return result;
    }
    result = authentication_.restart_fingerprint_verification();
    if (result != ESP_OK) {
        authentication_.lock();
        return result;
    }
    result = attempt_loaded_reference(TemplateRole::Backup,
                                      backup,
                                      authentication_result,
                                      progress,
                                      progress_context);
    if (result == ESP_ERR_NOT_FOUND) {
        rejected_ = true;
        return authentication_.submit_fingerprint_match(false);
    }
    if (result != ESP_OK) {
        authentication_.lock();
    }
    return result;
}

/**
 * @details Deriva la clave biometrica, descifra la plantilla, valida el perfil
 * actual del FPM10A y carga la referencia en su buffer 2.
 */
esp_err_t BiometricAuthenticationService::load_reference(
    const TemplateRole role,
    RecordMetadata& metadata) {
    metadata = {};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> biometric_key{};
    std::array<std::uint8_t, kTemplateSize> reference{};
    auto wipe = [&]() {
        vault::crypto::CryptoService::secure_zero(biometric_key.data(),
                                                   biometric_key.size());
        vault::crypto::CryptoService::secure_zero(reference.data(),
                                                   reference.size());
    };

    esp_err_t result = authentication_.derive_biometric_key(
        biometric_key.data());
    std::size_t reference_size = 0;
    if (result == ESP_OK) {
        result = store_.read(role,
                             biometric_key.data(),
                             reference.data(),
                             reference.size(),
                             reference_size,
                             &metadata);
    }
    Fpm10aSystemParameters parameters{};
    if (result == ESP_OK) {
        result = fingerprint_.read_system_parameters(parameters,
                                                      kMatchTimeoutMs);
    }
    if (result == ESP_OK && !profile_matches(metadata.sensor_profile,
                                              parameters)) {
        result = ESP_ERR_NOT_SUPPORTED;
    }
    if (result == ESP_OK && reference_size != kTemplateSize) {
        result = ESP_ERR_INVALID_SIZE;
    }
    if (result == ESP_OK) {
        result = fingerprint_.download_character(CharacterBuffer::Two,
                                                  reference.data(),
                                                  reference_size,
                                                  kTransferTimeoutMs);
    }
    wipe();
    if (result != ESP_OK) {
        metadata = {};
    }
    return result;
}

/**
 * @details Exige dos capturas coincidentes separadas por la retirada del dedo.
 * Los dos resultados se vinculan al mismo template_id en AuthenticationService.
 */
esp_err_t BiometricAuthenticationService::attempt_loaded_reference(
    const TemplateRole role,
    const RecordMetadata& metadata,
    ExternalAuthenticationResult& authentication_result,
    const AuthenticationStageCallback progress,
    void* const progress_context) {
    if (!notify(progress,
                progress_context,
                AuthenticationStage::ReferenceLoaded,
                role) ||
        !notify(progress,
                progress_context,
                AuthenticationStage::WaitingFirstSample,
                role)) {
        return ESP_ERR_INVALID_STATE;
    }
    struct CaptureContext {
        BiometricAuthenticationService* self;
        AuthenticationStageCallback progress;
        void* context;
        TemplateRole role;
    } capture_context{this, progress, progress_context, role};
    const auto observe = [](void* opaque, bool detected) -> bool {
        auto& capture = *static_cast<CaptureContext*>(opaque);
        if (capture.self->first_capture_started_) return true;
        if (detected) capture.self->first_capture_started_ = true;
        return capture.self->notify(capture.progress, capture.context,
            detected ? AuthenticationStage::FirstFingerDetected
                     : AuthenticationStage::FirstCapturePolling, capture.role);
    };
    esp_err_t result = fingerprint_.capture_character(
        CharacterBuffer::One, kCaptureTimeoutMs, observe, &capture_context);
    if (result != ESP_OK) {
        return result;
    }
    if (!notify(progress,
                progress_context,
                AuthenticationStage::VerifyingFirstSample,
                role)) {
        return ESP_ERR_INVALID_STATE;
    }
    BufferMatchResult first{};
    result = fingerprint_.match_character_buffers(first, kMatchTimeoutMs);
    if (result != ESP_OK) {
        return result;
    }
    if (!first.matched) {
        return ESP_ERR_NOT_FOUND;
    }
    result = authentication_.submit_fingerprint_match(
        true, metadata.template_id.data());
    if (result != ESP_ERR_NOT_FINISHED) {
        return result == ESP_OK ? ESP_ERR_INVALID_STATE : result;
    }

    if (!notify(progress,
                progress_context,
                AuthenticationStage::WaitingRemoval,
                role)) {
        return ESP_ERR_INVALID_STATE;
    }
    result = fingerprint_.wait_until_removed(kRemovalTimeoutMs);
    if (result != ESP_OK) {
        return result;
    }
    if (!notify(progress,
                progress_context,
                AuthenticationStage::WaitingSecondSample,
                role)) {
        return ESP_ERR_INVALID_STATE;
    }
    result = fingerprint_.capture_character(CharacterBuffer::One,
                                            kCaptureTimeoutMs);
    if (result != ESP_OK) {
        return result;
    }
    if (!notify(progress,
                progress_context,
                AuthenticationStage::VerifyingSecondSample,
                role)) {
        return ESP_ERR_INVALID_STATE;
    }
    BufferMatchResult second{};
    result = fingerprint_.match_character_buffers(second, kMatchTimeoutMs);
    if (result != ESP_OK) {
        return result;
    }
    if (!second.matched) {
        return ESP_ERR_NOT_FOUND;
    }
    result = authentication_.submit_fingerprint_match(
        true, metadata.template_id.data());
    if (result == ESP_OK) {
        authentication_result.unlocked = true;
        authentication_result.role = role;
        authentication_result.metadata = metadata;
        authentication_result.first_score = first.score;
        authentication_result.second_score = second.score;
        static_cast<void>(notify(progress,
                                 progress_context,
                                 AuthenticationStage::Complete,
                                 role));
    }
    return result;
}

bool BiometricAuthenticationService::notify(
    const AuthenticationStageCallback progress,
    void* const progress_context,
    const AuthenticationStage stage,
    const TemplateRole role) {
    const bool keep_going = progress == nullptr || progress(progress_context, stage, role);
    const bool can_cancel = !first_capture_started_ &&
        (stage == AuthenticationStage::WaitingFirstSample ||
         stage == AuthenticationStage::FirstCapturePolling);
    if (!keep_going && can_cancel) {
        cancelled_ = true;
        return false;
    }
    return true;
}

}  // namespace vault::biometric
