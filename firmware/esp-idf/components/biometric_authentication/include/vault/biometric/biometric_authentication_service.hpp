/**
 * @file biometric_authentication_service.hpp
 * @brief Autenticacion principal/respaldo con doble Match por identidad.
 * @ingroup biometric
 */
#pragma once

#include <cstdint>

#include "esp_err.h"

#include "vault/auth/authentication_service.hpp"
#include "vault/biometric/biometric_template_store.hpp"
#include "vault/fingerprint/fpm10a.hpp"

namespace vault::biometric {

/** @brief Etapas observables de una autenticacion externa. */
enum class AuthenticationStage : std::uint8_t {
    ReferenceLoaded,
    WaitingFirstSample,
    VerifyingFirstSample,
    WaitingRemoval,
    WaitingSecondSample,
    VerifyingSecondSample,
    SwitchingToBackup,
    Complete,
    FirstCapturePolling,
    FirstFingerDetected,
};

/** @brief Callback de progreso; `false` cancela y conserva la boveda cerrada. */
using AuthenticationStageCallback = bool (*)(
    void* context,
    AuthenticationStage stage,
    TemplateRole role);

/** @brief Rol, identidad y puntuaciones de una autenticacion terminada. */
struct ExternalAuthenticationResult {
    bool unlocked{false};
    TemplateRole role{TemplateRole::Primary};
    RecordMetadata metadata{};
    std::uint16_t first_score{};
    std::uint16_t second_score{};
};

/**
 * @brief Autentica con principal y fallback a respaldo desde `bio_tpl`.
 *
 * Carga una referencia en CharBuffer2 y exige dos muestras vivas que coincidan
 * con el mismo `template_id` dentro de la ventana de AuthenticationService.
 */
class BiometricAuthenticationService final {
public:
    static constexpr std::uint32_t kCaptureTimeoutMs = 30'000;
    static constexpr std::uint32_t kRemovalTimeoutMs = 15'000;
    static constexpr std::uint32_t kTransferTimeoutMs = 5'000;
    static constexpr std::uint32_t kMatchTimeoutMs = 3'000;

    BiometricAuthenticationService(
        vault::auth::AuthenticationService& authentication,
        vault::fingerprint::Fpm10a& fingerprint,
        BiometricTemplateStore& store);

    /**
     * @brief Ejecuta el segundo factor biometrico completo.
     * @pre PasswordAccepted, sesion UART externa preparada y store listo.
     * @param authentication_result Resultado valido si retorna `ESP_OK`.
     * @param progress Callback opcional de progreso y cancelacion.
     * @param progress_context Contexto opaco del callback.
     */
    [[nodiscard]] bool cancelled() const { return cancelled_; }
    [[nodiscard]] bool rejected() const { return rejected_; }

    [[nodiscard]] esp_err_t authenticate(
        ExternalAuthenticationResult& authentication_result,
        AuthenticationStageCallback progress = nullptr,
        void* progress_context = nullptr);

private:
    [[nodiscard]] esp_err_t load_reference(TemplateRole role,
                                           RecordMetadata& metadata);
    [[nodiscard]] esp_err_t attempt_loaded_reference(
        TemplateRole role,
        const RecordMetadata& metadata,
        ExternalAuthenticationResult& authentication_result,
        AuthenticationStageCallback progress,
        void* progress_context);
    [[nodiscard]] bool notify(AuthenticationStageCallback progress,
                                     void* progress_context,
                                     AuthenticationStage stage,
                                     TemplateRole role);

    vault::auth::AuthenticationService& authentication_;
    vault::fingerprint::Fpm10a& fingerprint_;
    BiometricTemplateStore& store_;
    bool first_capture_started_{false};
    bool cancelled_{false};
    bool rejected_{false};
};

}  // namespace vault::biometric
