/**
 * @file biometric_enrollment_service.cpp
 * @brief Flujo de captura, validacion y publicacion de una plantilla externa.
 */
#include "vault/biometric/biometric_enrollment_service.hpp"

#include <algorithm>
#include <array>

#include "esp_timer.h"

#include "vault/crypto/crypto_service.hpp"

namespace vault::biometric {
namespace {

using vault::fingerprint::BufferMatchResult;
using vault::fingerprint::CharacterBuffer;
using vault::fingerprint::Fpm10a;
using vault::fingerprint::Fpm10aSystemParameters;

SensorProfile to_sensor_profile(const Fpm10aSystemParameters& parameters) {
    return SensorProfile{
        parameters.system_id,
        parameters.capacity,
        parameters.security_level,
        parameters.packet_length_code,
        parameters.baud_factor,
    };
}

}  // namespace

BiometricEnrollmentService::BiometricEnrollmentService(
    vault::auth::AuthenticationService& authentication,
    Fpm10a& fingerprint,
    BiometricTemplateStore& store)
    : authentication_(authentication), fingerprint_(fingerprint), store_(store) {}

/**
 * @details Crea un modelo con dos muestras, comprueba que no duplique el otro
 * rol y verifica desde almacenamiento una muestra positiva y otra negativa
 * antes de publicar el commit. Un plazo total limita todas las etapas.
 */
esp_err_t BiometricEnrollmentService::enroll(
    const TemplateRole role,
    const bool replace_existing,
    ExternalEnrollmentResult& enrollment,
    const EnrollmentStageCallback progress,
    void* const progress_context) {
    enrollment = {};
    if (!valid_role(role)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (authentication_.state() != vault::auth::State::PasswordAccepted ||
        !fingerprint_.ready() || !fingerprint_.external_session_ready() ||
        !store_.ready()) {
        return ESP_ERR_INVALID_STATE;
    }

    const std::int64_t deadline_us =
        esp_timer_get_time() + static_cast<std::int64_t>(kTotalTimeoutMs) * 1000;
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> biometric_key{};
    std::array<std::uint8_t, kTemplateSize> model{};
    std::array<std::uint8_t, kTemplateSize> prepared_model{};
    std::array<std::uint8_t, kTemplateSize> other_model{};
    auto wipe = [&]() {
        vault::crypto::CryptoService::secure_zero(biometric_key.data(),
                                                   biometric_key.size());
        vault::crypto::CryptoService::secure_zero(model.data(), model.size());
        vault::crypto::CryptoService::secure_zero(prepared_model.data(),
                                                   prepared_model.size());
        vault::crypto::CryptoService::secure_zero(other_model.data(),
                                                   other_model.size());
    };

    esp_err_t result = authentication_.derive_biometric_key(
        biometric_key.data());
    RoleScanResult role_state{};
    if (result == ESP_OK) {
        result = store_.scan(role, biometric_key.data(), role_state);
        if (result == ESP_ERR_NOT_FOUND) {
            role_state = {};
            result = ESP_OK;
        }
    }
    if (result == ESP_OK && role_state.has_active && !replace_existing) {
        result = ESP_ERR_INVALID_STATE;
    }

    Fpm10aSystemParameters parameters{};
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::ReadingSensorProfile)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kMatchTimeoutMs);
        result = timeout == 0 ? ESP_ERR_TIMEOUT
                              : fingerprint_.read_system_parameters(parameters,
                                                                    timeout);
    }

    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::WaitingFirstSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kCaptureTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.capture_character(CharacterBuffer::One,
                                                      timeout);
    }
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::WaitingRemoval)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kRemovalTimeoutMs);
        result = timeout == 0 ? ESP_ERR_TIMEOUT
                              : fingerprint_.wait_until_removed(timeout);
    }
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::WaitingSecondSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kCaptureTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.capture_character(CharacterBuffer::Two,
                                                      timeout);
    }
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::CreatingModel)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kRegisterModelTimeoutMs);
        result = timeout == 0 ? ESP_ERR_TIMEOUT
                              : fingerprint_.register_model(timeout);
    }

    std::size_t model_size = 0;
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::ExportingModel)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(deadline_us,
                                                       kUploadTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.upload_character(CharacterBuffer::One,
                                                     model.data(),
                                                     model.size(),
                                                     model_size,
                                                     timeout);
    }
    if (result == ESP_OK && model_size != kTemplateSize) {
        result = ESP_ERR_INVALID_SIZE;
    }

    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::CheckingOtherRole)) {
        result = ESP_ERR_INVALID_STATE;
    }
    std::size_t other_size = 0;
    RecordMetadata other_metadata{};
    if (result == ESP_OK) {
        const esp_err_t other_result = store_.read(other_role(role),
                                                   biometric_key.data(),
                                                   other_model.data(),
                                                   other_model.size(),
                                                   other_size,
                                                   &other_metadata);
        if (other_result == ESP_OK) {
            const std::uint32_t transfer_timeout = bounded_timeout(
                deadline_us, kTransferTimeoutMs);
            result = transfer_timeout == 0
                         ? ESP_ERR_TIMEOUT
                         : fingerprint_.download_character(CharacterBuffer::Two,
                                                           other_model.data(),
                                                           other_size,
                                                           transfer_timeout);
            BufferMatchResult distinct_match{};
            if (result == ESP_OK) {
                const std::uint32_t match_timeout = bounded_timeout(
                    deadline_us, kMatchTimeoutMs);
                result = match_timeout == 0
                             ? ESP_ERR_TIMEOUT
                             : fingerprint_.match_character_buffers(
                                   distinct_match, match_timeout);
            }
            if (result == ESP_OK && distinct_match.matched) {
                result = ESP_ERR_INVALID_STATE;
            }
        } else if (other_result != ESP_ERR_NOT_FOUND) {
            result = other_result;
        }
    }
    vault::crypto::CryptoService::secure_zero(other_model.data(),
                                               other_model.size());

    PreparedTemplateWrite prepared{};
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::PreparingStorage)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK && bounded_timeout(deadline_us, 1) == 0) {
        result = ESP_ERR_TIMEOUT;
    }
    if (result == ESP_OK) {
        result = store_.prepare_write(role,
                                      biometric_key.data(),
                                      to_sensor_profile(parameters),
                                      model.data(),
                                      model_size,
                                      replace_existing,
                                      prepared);
    }
    vault::crypto::CryptoService::secure_zero(model.data(), model.size());

    std::size_t prepared_size = 0;
    RecordMetadata verified_metadata{};
    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::VerifyingPreparedStorage)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        result = store_.read_prepared(prepared,
                                      biometric_key.data(),
                                      prepared_model.data(),
                                      prepared_model.size(),
                                      prepared_size,
                                      &verified_metadata);
    }
    if (result == ESP_OK && prepared_size != kTemplateSize) {
        result = ESP_ERR_INVALID_SIZE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(deadline_us,
                                                       kTransferTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.download_character(CharacterBuffer::Two,
                                                       prepared_model.data(),
                                                       prepared_size,
                                                       timeout);
    }
    vault::crypto::CryptoService::secure_zero(prepared_model.data(),
                                               prepared_model.size());

    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::WaitingPositiveRemoval)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kVerificationRemovalTimeoutMs);
        result = timeout == 0 ? ESP_ERR_TIMEOUT
                              : fingerprint_.wait_until_removed(timeout);
    }
    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::WaitingPositiveSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kVerificationCaptureTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.capture_character(CharacterBuffer::One,
                                                      timeout);
    }
    BufferMatchResult positive{};
    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::VerifyingPositiveSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(deadline_us,
                                                       kMatchTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.match_character_buffers(positive, timeout);
    }
    if (result == ESP_OK && !positive.matched) {
        result = ESP_ERR_INVALID_STATE;
    }

    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::WaitingNegativeRemoval)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kVerificationRemovalTimeoutMs);
        result = timeout == 0 ? ESP_ERR_TIMEOUT
                              : fingerprint_.wait_until_removed(timeout);
    }
    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::WaitingNegativeSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(
            deadline_us, kVerificationCaptureTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.capture_character(CharacterBuffer::One,
                                                      timeout);
    }
    BufferMatchResult negative{};
    if (result == ESP_OK &&
        !notify(progress,
                progress_context,
                EnrollmentStage::VerifyingNegativeSample)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        const std::uint32_t timeout = bounded_timeout(deadline_us,
                                                       kMatchTimeoutMs);
        result = timeout == 0
                     ? ESP_ERR_TIMEOUT
                     : fingerprint_.match_character_buffers(negative, timeout);
    }
    if (result == ESP_OK && negative.matched) {
        result = ESP_ERR_INVALID_STATE;
    }

    RecordMetadata committed{};
    if (result == ESP_OK &&
        !notify(progress, progress_context, EnrollmentStage::CommittingStorage)) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK && bounded_timeout(deadline_us, 1) == 0) {
        result = ESP_ERR_TIMEOUT;
    }
    if (result == ESP_OK) {
        result = store_.commit_prepared(prepared,
                                        biometric_key.data(),
                                        committed);
    }
    if (result == ESP_OK) {
        enrollment.metadata = committed;
        enrollment.positive_score = positive.score;
        enrollment.negative_score = negative.score;
        static_cast<void>(notify(progress,
                                 progress_context,
                                 EnrollmentStage::Complete));
    }

    wipe();
    return result;
}

bool BiometricEnrollmentService::valid_role(const TemplateRole role) {
    return role == TemplateRole::Primary || role == TemplateRole::Backup;
}

TemplateRole BiometricEnrollmentService::other_role(const TemplateRole role) {
    return role == TemplateRole::Primary ? TemplateRole::Backup
                                         : TemplateRole::Primary;
}

std::uint32_t BiometricEnrollmentService::bounded_timeout(
    const std::int64_t deadline_us,
    const std::uint32_t stage_timeout_ms) {
    const std::int64_t remaining_us = deadline_us - esp_timer_get_time();
    if (remaining_us <= 0 || stage_timeout_ms == 0) {
        return 0;
    }
    const std::uint64_t rounded_ms =
        (static_cast<std::uint64_t>(remaining_us) + 999U) / 1000U;
    return static_cast<std::uint32_t>(
        std::min<std::uint64_t>(rounded_ms, stage_timeout_ms));
}

bool BiometricEnrollmentService::notify(
    const EnrollmentStageCallback progress,
    void* const progress_context,
    const EnrollmentStage stage) {
    return progress == nullptr || progress(progress_context, stage);
}

}  // namespace vault::biometric
