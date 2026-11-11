/**
 * @file biometric_enrollment_service.hpp
 * @brief Alta externa de roles biometricos con validacion previa al commit.
 * @ingroup biometric
 */
#pragma once

#include <cstdint>

#include "esp_err.h"

#include "vault/auth/authentication_service.hpp"
#include "vault/biometric/biometric_template_store.hpp"
#include "vault/fingerprint/fpm10a.hpp"

namespace vault::biometric {

/** @brief Etapas observables del enrolamiento externo. */
enum class EnrollmentStage : std::uint8_t {
    ReadingSensorProfile,
    WaitingFirstSample,
    WaitingRemoval,
    WaitingSecondSample,
    CreatingModel,
    ExportingModel,
    CheckingOtherRole,
    PreparingStorage,
    VerifyingPreparedStorage,
    WaitingPositiveRemoval,
    WaitingPositiveSample,
    VerifyingPositiveSample,
    WaitingNegativeRemoval,
    WaitingNegativeSample,
    VerifyingNegativeSample,
    CommittingStorage,
    Complete,
};

/** @brief Callback de progreso; `false` cancela antes de continuar. */
using EnrollmentStageCallback = bool (*)(void* context,
                                          EnrollmentStage stage);

/** @brief Metadatos y puntuaciones obtenidos tras un commit correcto. */
struct ExternalEnrollmentResult {
    RecordMetadata metadata{};
    std::uint16_t positive_score{};
    std::uint16_t negative_score{};
};

/**
 * @brief Exporta, valida y persiste una plantilla fuera del FPM10A.
 *
 * La secuencia captura dos muestras, crea el modelo, exige que sea distinto al
 * otro rol, escribe PREPARED, realiza controles positivo y negativo y solo
 * entonces publica el commit.
 */
class BiometricEnrollmentService final {
public:
    // Plazos del flujo de enrolamiento.
    // No modifican la ventana de autenticacion de doble Match.
    static constexpr std::uint32_t kTotalTimeoutMs = 240'000;
    static constexpr std::uint32_t kCaptureTimeoutMs = 30'000;
    static constexpr std::uint32_t kRemovalTimeoutMs = 15'000;
    static constexpr std::uint32_t kRegisterModelTimeoutMs = 3'000;
    static constexpr std::uint32_t kUploadTimeoutMs = 5'000;
    static constexpr std::uint32_t kVerificationCaptureTimeoutMs = 30'000;
    static constexpr std::uint32_t kVerificationRemovalTimeoutMs = 15'000;
    static constexpr std::uint32_t kTransferTimeoutMs = 5'000;
    static constexpr std::uint32_t kMatchTimeoutMs = 3'000;

    BiometricEnrollmentService(
        vault::auth::AuthenticationService& authentication,
        vault::fingerprint::Fpm10a& fingerprint,
        BiometricTemplateStore& store);

    /**
     * @brief Enrola un rol dentro de una ventana global de kTotalTimeoutMs.
     * @pre PasswordAccepted, sesion UART externa preparada y store listo.
     * @param role Rol principal o de respaldo.
     * @param replace_existing Debe ser `true` si el rol ya existe.
     * @param enrollment Resultado valido solamente si retorna `ESP_OK`.
     * @param progress Callback opcional de progreso y cancelacion.
     * @param progress_context Contexto opaco del callback.
     * @return `ESP_OK` despues de validar controles y escribir el commit.
     */
    [[nodiscard]] esp_err_t enroll(
        TemplateRole role,
        bool replace_existing,
        ExternalEnrollmentResult& enrollment,
        EnrollmentStageCallback progress = nullptr,
        void* progress_context = nullptr);

private:
    [[nodiscard]] static bool valid_role(TemplateRole role);
    [[nodiscard]] static TemplateRole other_role(TemplateRole role);
    [[nodiscard]] static std::uint32_t bounded_timeout(
        std::int64_t deadline_us,
        std::uint32_t stage_timeout_ms);
    [[nodiscard]] static bool notify(EnrollmentStageCallback progress,
                                     void* progress_context,
                                     EnrollmentStage stage);

    vault::auth::AuthenticationService& authentication_;
    vault::fingerprint::Fpm10a& fingerprint_;
    BiometricTemplateStore& store_;
};

}  // namespace vault::biometric
