/********************************************************
 * Module name: FPM10A fingerprint driver
 *
 * Module description:
 * Exchanges binary command and acknowledgement packets with one FPM10A.
 * Manages the owner template in slot zero and a recoverable device password.
 * The sensor UART is not a cryptographically authenticated transport.
 ********************************************************/

/**
 * @file fpm10a.cpp
 * @brief Transporte UART y operaciones de alto nivel del sensor FPM10A.
 * @details Separa comandos, respuestas y transferencias de paquetes de datos;
 * tambien conserva el estado de sincronizacion de la credencial del sensor.
 */
#include "vault/fingerprint/fpm10a.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "sdkconfig.h"

#include "vault/board/pins.hpp"
#include "vault/auth/authentication_service.hpp"
#include "vault/fingerprint/fpm10a_protocol.hpp"
#include "vault/fingerprint/match_payload.hpp"
#include "vault/fingerprint/session_credentials.hpp"
#include "vault/testing/fault_injection.hpp"

namespace vault::fingerprint {
namespace {

constexpr char kNamespace[] = "vault_fpm10a";
constexpr char kPasswordKey[] = "password";
constexpr char kPendingKey[] = "pending";
constexpr char kHasPendingKey[] = "has_pending";
constexpr char kPendingVerifiedKey[] = "pending_ok";
constexpr char kLegacyPendingPowerGuardKey[] = "pwr_guard";
constexpr char kBaudKey[] = "baud";

constexpr std::uint8_t kGetImage = 0x01;
constexpr std::uint8_t kGenerateCharacter = 0x02;
constexpr std::uint8_t kMatch = 0x03;
constexpr std::uint8_t kSearch = 0x04;
constexpr std::uint8_t kRegisterModel = 0x05;
constexpr std::uint8_t kStoreCharacter = 0x06;
constexpr std::uint8_t kLoadCharacter = 0x07;
constexpr std::uint8_t kUploadCharacter = 0x08;
constexpr std::uint8_t kDownloadCharacter = 0x09;
constexpr std::uint8_t kDeleteCharacter = 0x0C;
constexpr std::uint8_t kEmptyDatabase = 0x0D;
constexpr std::uint8_t kReadSystemParameters = 0x0F;
constexpr std::uint8_t kSetPassword = 0x12;
constexpr std::uint8_t kVerifyPassword = 0x13;

constexpr std::uint8_t kConfirmationOk = 0x00;
constexpr std::uint8_t kConfirmationNoFinger = 0x02;
constexpr std::uint8_t kConfirmationNotFound = 0x09;
constexpr std::uint8_t kConfirmationInvalidTemplate = 0x0C;

constexpr std::uint32_t kPollDelayMs = 60;

void put_u32_be(std::uint8_t* output, const std::uint32_t value) {
    output[0] = static_cast<std::uint8_t>(value >> 24);
    output[1] = static_cast<std::uint8_t>(value >> 16);
    output[2] = static_cast<std::uint8_t>(value >> 8);
    output[3] = static_cast<std::uint8_t>(value);
}

std::uint16_t get_u16_be(const std::uint8_t* input) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(input[0]) << 8) | input[1]);
}

std::uint32_t get_u32_be(const std::uint8_t* input) {
    return (static_cast<std::uint32_t>(input[0]) << 24U) |
           (static_cast<std::uint32_t>(input[1]) << 16U) |
           (static_cast<std::uint32_t>(input[2]) << 8U) |
           static_cast<std::uint32_t>(input[3]);
}

esp_err_t confirmation_error(const std::uint8_t confirmation) {
    if (confirmation == kConfirmationOk) return ESP_OK;
    if (confirmation == kConfirmationNoFinger) return ESP_ERR_NOT_FOUND;
    if (confirmation == kConfirmationNotFound ||
        confirmation == kConfirmationInvalidTemplate) {
        return ESP_ERR_NOT_FOUND;
    }
    return ESP_FAIL;
}

}  // namespace

Fpm10a::~Fpm10a() {
    if (driver_installed_) {
        uart_driver_delete(uart_port_);
    }
}

esp_err_t Fpm10a::initialize() {
    if (ready_ || driver_installed_) return ESP_ERR_INVALID_STATE;

    uart_config_t configuration{};
    configuration.baud_rate = CONFIG_VAULT_FPM10A_PRIMARY_BAUD;
    configuration.data_bits = UART_DATA_8_BITS;
    configuration.parity = UART_PARITY_DISABLE;
    configuration.stop_bits = UART_STOP_BITS_1;
    configuration.flow_ctrl = UART_HW_FLOWCTRL_DISABLE;
    configuration.source_clk = UART_SCLK_DEFAULT;

    esp_err_t result = uart_driver_install(uart_port_, 512, 0, 0, nullptr, 0);
    if (result != ESP_OK) return result;
    driver_installed_ = true;
    result = uart_param_config(uart_port_, &configuration);
    if (result == ESP_OK) {
        result = uart_set_pin(uart_port_,
                              vault::board::kFingerprintUartTx,
                              vault::board::kFingerprintUartRx,
                              UART_PIN_NO_CHANGE,
                              UART_PIN_NO_CHANGE);
    }
    if (result != ESP_OK) return result;

    std::uint32_t active_password = 0;
    std::uint32_t pending_password = 0;
    bool has_active = false;
    bool has_pending = false;
    bool pending_verified = false;
    int saved_baud = 0;
    result = load_password_state(active_password,
                                 has_active,
                                 pending_password,
                                 has_pending,
                                 pending_verified,
                                 saved_baud);
    if (result != ESP_OK) return result;

    pending_password_ = pending_password;
    has_pending_password_ = has_pending;
    pending_password_verified_ = pending_verified;

#if CONFIG_VAULT_FPM10A_SESSION_COMPATIBILITY
    // No sondear ni adoptar fabrica antes de PasswordAccepted. ready_ significa
    // transporte inicializado; las API biometricas externas exigen otra puerta.
    baud_rate_ = saved_baud > 0 ? saved_baud : CONFIG_VAULT_FPM10A_PRIMARY_BAUD;
    result = set_baud_rate(baud_rate_);
    ready_ = result == ESP_OK;
    return result;
#endif

    int detected_baud = 0;
    if (has_pending) {
        // Una transicion pendiente tiene prioridad. SetPwd puede haber llegado
        // al sensor justo antes de un corte, aunque NVS conserve la clave activa.
        result = probe_password(pending_password, detected_baud, saved_baud);
        if (result == ESP_OK) {
            device_password_ = pending_password;
            password_protected_ = true;
            if (!pending_verified) {
                // Una transicion antigua se migra a verificada, pero ningun
                // tipo de reinicio basta para promoverla automaticamente.
                result = mark_pending_password_verified();
                if (result == ESP_OK) pending_password_verified_ = true;
            }
        } else if (has_active) {
            result = probe_password(active_password, detected_baud, saved_baud);
            if (result == ESP_OK) {
                device_password_ = active_password;
                password_protected_ = true;
                result = clear_pending_password();
                if (result == ESP_OK) {
                    pending_password_ = 0;
                    has_pending_password_ = false;
                    pending_password_verified_ = false;
                }
            } else {
                result = probe_password(0, detected_baud, saved_baud);
                if (result == ESP_OK) {
                    credentials_out_of_sync_ = true;
                    password_persistence_failed_ = pending_verified;
                }
            }
        } else {
            result = probe_password(0, detected_baud, saved_baud);
            if (result == ESP_OK && pending_verified) {
                // SetPwd fue verificado durante la sesion anterior, pero se
                // perdio al retirar la alimentacion.
                credentials_out_of_sync_ = true;
                password_persistence_failed_ = true;
            }
        }
    } else if (has_active) {
        result = probe_password(active_password, detected_baud, saved_baud);
        if (result == ESP_OK) {
            device_password_ = active_password;
            password_protected_ = true;
        } else {
            // Un modulo con la clave de fabrica requiere iniciar la recuperacion
            // autenticada desde el menu.
            result = probe_password(0, detected_baud, saved_baud);
            if (result == ESP_OK) credentials_out_of_sync_ = true;
        }
    } else {
        result = probe_password(0, detected_baud);
    }
    if (result != ESP_OK) return result;

    baud_rate_ = detected_baud;
    ready_ = true;
    return ESP_OK;
}

bool Fpm10a::ready() const {
    return ready_;
}

bool Fpm10a::external_session_ready() const {
    return external_session_ready_;
}

void Fpm10a::invalidate_external_session() {
    external_session_ready_ = false;
}

struct Fpm10a::SessionPort {
    Fpm10a& sensor;
    esp_err_t verify(const std::uint32_t password) {
        int detected = 0;
        const esp_err_t result = sensor.probe_password(
            password, detected, sensor.baud_rate_);
        if (result == ESP_OK) sensor.baud_rate_ = detected;
        return result;
    }
    std::uint32_t generate_nonzero() {
        std::uint32_t value = 0;
        do { value = esp_random(); } while (value == 0);
        return value;
    }
    esp_err_t save_pending(const std::uint32_t password) {
        const esp_err_t result = sensor.save_pending_password(
            password, sensor.baud_rate_);
        if (result == ESP_OK) {
            sensor.pending_password_ = password;
            sensor.has_pending_password_ = true;
            sensor.pending_password_verified_ = false;
        }
        return result;
    }
    esp_err_t set_and_verify(const std::uint32_t password) {
        esp_err_t result = sensor.set_password(password);
        if (result == ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(CONFIG_VAULT_FPM10A_SET_PASSWORD_SETTLE_MS));
            result = sensor.verify_password(password);
        }
        return result;
    }
    esp_err_t mark_verified() {
        const esp_err_t result = sensor.mark_pending_password_verified();
        if (result == ESP_OK) sensor.pending_password_verified_ = true;
        return result;
    }
};

esp_err_t Fpm10a::prepare_external_session(
    const vault::auth::AuthenticationService& authentication) {
    external_session_ready_ = false;
    if (!ready_ || authentication.state() != vault::auth::State::PasswordAccepted) {
        return ESP_ERR_INVALID_STATE;
    }
#if CONFIG_VAULT_FPM10A_SESSION_COMPATIBILITY
    SessionCredentials state{};
    int saved_baud = 0;
    esp_err_t result = load_password_state(state.active, state.has_active,
                                          state.pending, state.has_pending,
                                          state.pending_verified, saved_baud);
    if (result != ESP_OK) return result;
    SessionPort port{*this};
    const auto outcome = prepare_session_credentials(
        port, state, ready_, true, session_compatibility_enabled());
    if (outcome.result != ESP_OK) {
        password_protected_ = false;
        credentials_out_of_sync_ = true;
        return outcome.result;
    }
    device_password_ = outcome.credential;
    password_protected_ = true;
    credentials_out_of_sync_ = false;
    // Observacion de perdida, no puerta de borrado ni certificado de cold boot.
    password_persistence_failed_ = outcome.used_factory &&
                                    (state.has_active || state.pending_verified);
    external_session_ready_ = true;
    return ESP_OK;
#else
    esp_err_t result = provision_device_password();
    if (result == ESP_OK && password_activation_pending()) {
        result = ESP_ERR_NOT_FINISHED;
    }
    if (result == ESP_OK && credentials_out_of_sync()) {
        result = ESP_ERR_INVALID_STATE;
    }
    external_session_ready_ = result == ESP_OK;
    return result;
#endif
}

bool Fpm10a::credentials_out_of_sync() const {
    return credentials_out_of_sync_;
}

bool Fpm10a::password_activation_pending() const {
    return has_pending_password_;
}

bool Fpm10a::password_persistence_failed() const {
    return password_persistence_failed_;
}

int Fpm10a::baud_rate() const {
    return baud_rate_;
}

std::uint8_t Fpm10a::last_instruction() const {
    return last_instruction_;
}

const std::array<std::uint8_t, 9>& Fpm10a::last_response_header() const {
    return last_response_header_;
}

#if CONFIG_VAULT_FPM10A_READ_ONLY_DIAGNOSTICS
esp_err_t Fpm10a::probe_factory_password_for_diagnostic(
    FactoryPasswordProbe& probe) {
    probe = {};
    if (!ready_ || baud_rate_ <= 0) return ESP_ERR_INVALID_STATE;

    probe.result = probe_password(0, probe.detected_baud, baud_rate_);
    probe.accepted = probe.result == ESP_OK;

    // probe_password cambia el UART al ultimo baud probado. Restaurarlo hace
    // que la posterior consulta LoadChar use el baud ya confirmado.
    return set_baud_rate(baud_rate_);
}
#endif

#if CONFIG_VAULT_FPM10A_PASSWORD_PERSISTENCE_TEST
esp_err_t Fpm10a::apply_active_password_for_persistence_test(
    const std::uint32_t active_password) {
    if (!ready_ || !credentials_out_of_sync_ || active_password == 0) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t result = set_password(active_password);
    if (result == ESP_OK) {
        vTaskDelay(pdMS_TO_TICKS(CONFIG_VAULT_FPM10A_PASSWORD_SETTLE_MS));
        result = verify_password(active_password);
    }
    if (result == ESP_OK) {
        device_password_ = active_password;
        password_protected_ = true;
        credentials_out_of_sync_ = false;
    }
    return result;
}
#endif

esp_err_t Fpm10a::provision_device_password() {
#if CONFIG_VAULT_FPM10A_SESSION_COMPATIBILITY
    // En este perfil SetPwd requiere AuthenticationService::PasswordAccepted.
    // Los consumidores externos deben usar prepare_external_session().
    return ESP_ERR_NOT_SUPPORTED;
#else
    if (!ready_) return ESP_ERR_INVALID_STATE;
    if (password_protected_) return ESP_OK;

    std::uint32_t candidate = pending_password_;
    esp_err_t result = ESP_OK;
    if (!has_pending_password_) {
        do {
            candidate = esp_random();
        } while (candidate == 0);
        result = save_pending_password(candidate, baud_rate_);
        if (result == ESP_OK) {
            pending_password_ = candidate;
            has_pending_password_ = true;
            pending_password_verified_ = false;
        }
    }

    if (result == ESP_OK) result = set_password(candidate);
    if (result == ESP_OK) {
        vTaskDelay(pdMS_TO_TICKS(CONFIG_VAULT_FPM10A_SET_PASSWORD_SETTLE_MS));
        result = verify_password(candidate);
    }
    if (result == ESP_OK) result = mark_pending_password_verified();
    if (result == ESP_OK) {
        device_password_ = candidate;
        password_protected_ = true;
        credentials_out_of_sync_ = false;
        pending_password_verified_ = true;
    }
    return result;
#endif
}

esp_err_t Fpm10a::owner_enrolled(bool& enrolled) {
    enrolled = false;
    if (!ready_) return ESP_ERR_INVALID_STATE;
    const std::array<std::uint8_t, 3> parameters{
        1,
        static_cast<std::uint8_t>(kOwnerTemplateId >> 8),
        static_cast<std::uint8_t>(kOwnerTemplateId),
    };
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kLoadCharacter,
                                     parameters.data(),
                                     parameters.size(),
                                     response,
                                     response_size,
                                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    if (response_size < 1) return ESP_ERR_INVALID_RESPONSE;
    if (response[0] == kConfirmationOk) {
        enrolled = true;
        return ESP_OK;
    }
    if (response[0] == kConfirmationInvalidTemplate) return ESP_OK;
    return confirmation_error(response[0]);
}

esp_err_t Fpm10a::enroll_owner(
    const std::uint32_t timeout_ms,
    const EnrollmentProgressCallback progress,
    void* const progress_context) {
    if (!ready_ || timeout_ms == 0) return ESP_ERR_INVALID_STATE;
    const std::int64_t deadline =
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000;

    esp_err_t result = capture_to_buffer(1,
                                         deadline,
                                         progress,
                                         progress_context,
                                         EnrollmentPhase::WaitingFirstSample);
    if (result == ESP_OK) {
        result = wait_for_removal(deadline, progress, progress_context);
    }
    if (result == ESP_OK) {
        result = capture_to_buffer(2,
                                   deadline,
                                   progress,
                                   progress_context,
                                   EnrollmentPhase::WaitingSecondSample);
    }

    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    if (result == ESP_OK) {
        if (progress != nullptr &&
            !progress(progress_context, EnrollmentPhase::CreatingModel)) {
            return ESP_ERR_INVALID_STATE;
        }
        result = command(kRegisterModel,
                         nullptr,
                         0,
                         response,
                         response_size,
                         CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    }
    if (result == ESP_OK &&
        (response_size < 1 || response[0] != kConfirmationOk)) {
        result = response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                                   : confirmation_error(response[0]);
    }
    const std::array<std::uint8_t, 3> store_parameters{
        2,
        static_cast<std::uint8_t>(kOwnerTemplateId >> 8),
        static_cast<std::uint8_t>(kOwnerTemplateId),
    };
    if (result == ESP_OK) {
        if (progress != nullptr &&
            !progress(progress_context, EnrollmentPhase::StoringModel)) {
            return ESP_ERR_INVALID_STATE;
        }
        result = command(kStoreCharacter,
                         store_parameters.data(),
                         store_parameters.size(),
                         response,
                         response_size,
                         CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    }
    if (result == ESP_OK &&
        (response_size < 1 || response[0] != kConfirmationOk)) {
        result = response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                                   : confirmation_error(response[0]);
    }
    if (result == ESP_OK && progress != nullptr) {
        static_cast<void>(progress(progress_context, EnrollmentPhase::Complete));
    }
    return result;
}

esp_err_t Fpm10a::match_owner(const std::uint32_t timeout_ms,
                              MatchResult& match) {
    match = {};
    match.confirmation_code = 0xFF;
    if (!ready_ || timeout_ms == 0) return ESP_ERR_INVALID_STATE;
    const std::int64_t deadline =
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000;
    esp_err_t result = capture_to_buffer(1, deadline);
    if (result != ESP_OK) return result;

    const std::array<std::uint8_t, 5> parameters{1, 0, 0, 0, 1};
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    result = command(kSearch,
                     parameters.data(),
                     parameters.size(),
                     response,
                     response_size,
                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    if (response_size < 1) return ESP_ERR_INVALID_RESPONSE;
    match.confirmation_code = response[0];
    if (response[0] == kConfirmationNotFound) return ESP_OK;
    if (response[0] != kConfirmationOk || response_size < 5) {
        return confirmation_error(response[0]);
    }
    match.template_id = get_u16_be(response.data() + 1);
    match.score = get_u16_be(response.data() + 3);
    match.matched = match.template_id == kOwnerTemplateId;
    return ESP_OK;
}

esp_err_t Fpm10a::read_system_parameters(
    Fpm10aSystemParameters& parameters,
    const std::uint32_t timeout_ms) {
    return read_system_parameters_with_timeout(timeout_ms, parameters);
}

esp_err_t Fpm10a::capture_character(const CharacterBuffer buffer,
                                    const std::uint32_t timeout_ms,
                                    const CaptureObservationCallback observation,
                                    void* const observation_context) {
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!valid_character_buffer(buffer)) {
        return ESP_ERR_INVALID_ARG;
    }
    const std::int64_t deadline_us =
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000;
    return capture_to_buffer(static_cast<std::uint8_t>(buffer), deadline_us,
                             nullptr, nullptr, EnrollmentPhase::WaitingFirstSample,
                             observation, observation_context);
}

esp_err_t Fpm10a::register_model(const std::uint32_t timeout_ms) {
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kRegisterModel,
                                     nullptr,
                                     0,
                                     response,
                                     response_size,
                                     timeout_ms);
    if (result != ESP_OK) {
        return result;
    }
    return response_size == 1 ? confirmation_error(response[0])
                              : ESP_ERR_INVALID_RESPONSE;
}

esp_err_t Fpm10a::upload_character(
    const CharacterBuffer buffer,
    std::uint8_t* output,
    const std::size_t output_capacity,
    std::size_t& output_size,
    const std::uint32_t timeout_ms) {
    output_size = 0;
    if (output != nullptr && output_capacity >= kExternalTemplateSize) {
        secure_zero(output, kExternalTemplateSize);
    }
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!valid_character_buffer(buffer) || output == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (output_capacity < kExternalTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    const std::int64_t deadline_us =
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000;
    Fpm10aSystemParameters parameters = system_parameters_;
    esp_err_t result = ESP_OK;
    if (!has_system_parameters_) {
        result = read_system_parameters_with_timeout(
            remaining_timeout_ms(deadline_us), parameters);
    }

    const std::uint8_t buffer_id = static_cast<std::uint8_t>(buffer);
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    if (result == ESP_OK) {
        const std::uint32_t remaining = remaining_timeout_ms(deadline_us);
        result = remaining == 0
                     ? ESP_ERR_TIMEOUT
                     : command(kUploadCharacter,
                               &buffer_id,
                               1,
                               response,
                               response_size,
                               remaining);
    }
    if (result == ESP_OK &&
        (response_size != 1 || response[0] != kConfirmationOk)) {
        result = response_size != 1 ? ESP_ERR_INVALID_RESPONSE
                                    : confirmation_error(response[0]);
    }
    if (result == ESP_OK) {
        result = receive_character_data(parameters,
                                        output,
                                        output_capacity,
                                        output_size,
                                        deadline_us);
    }
    if (result != ESP_OK) {
        output_size = 0;
        secure_zero(output, kExternalTemplateSize);
    }
    return result;
}

esp_err_t Fpm10a::download_character(
    const CharacterBuffer buffer,
    const std::uint8_t* input,
    const std::size_t input_size,
    const std::uint32_t timeout_ms) {
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!valid_character_buffer(buffer) || input == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (input_size != kExternalTemplateSize) {
        return ESP_ERR_INVALID_SIZE;
    }

    const std::int64_t deadline_us =
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000;
    Fpm10aSystemParameters parameters = system_parameters_;
    esp_err_t result = ESP_OK;
    if (!has_system_parameters_) {
        result = read_system_parameters_with_timeout(
            remaining_timeout_ms(deadline_us), parameters);
    }

    const std::uint8_t buffer_id = static_cast<std::uint8_t>(buffer);
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    if (result == ESP_OK) {
        const std::uint32_t remaining = remaining_timeout_ms(deadline_us);
        result = remaining == 0
                     ? ESP_ERR_TIMEOUT
                     : command(kDownloadCharacter,
                               &buffer_id,
                               1,
                               response,
                               response_size,
                               remaining);
    }
    if (result == ESP_OK &&
        (response_size != 1 || response[0] != kConfirmationOk)) {
        result = response_size != 1 ? ESP_ERR_INVALID_RESPONSE
                                    : confirmation_error(response[0]);
    }
    if (result == ESP_OK) {
        result = send_character_data(parameters,
                                     input,
                                     input_size,
                                     deadline_us);
    }
    return result;
}

esp_err_t Fpm10a::match_character_buffers(
    BufferMatchResult& match,
    const std::uint32_t timeout_ms) {
    match = {};
    match.confirmation_code = 0xFF;
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kMatch,
                                     nullptr,
                                     0,
                                     response,
                                     response_size,
                                     timeout_ms);
    if (result != ESP_OK) {
        return result;
    }
    const auto decoded = decode_match_payload(response.data(), response_size);
    match.confirmation_code = decoded.confirmation_code;
    if (decoded.status == MatchPayloadStatus::Invalid) return ESP_ERR_INVALID_RESPONSE;
    if (decoded.status == MatchPayloadStatus::SensorError) {
        return confirmation_error(decoded.confirmation_code);
    }
    match.score = decoded.score;
    match.matched = decoded.status == MatchPayloadStatus::Matched;
    return ESP_OK;
}

esp_err_t Fpm10a::wait_until_removed(const std::uint32_t timeout_ms) {
    if (!ready_ || timeout_ms == 0) return ESP_ERR_INVALID_STATE;
    return wait_for_removal(
        esp_timer_get_time() + static_cast<std::int64_t>(timeout_ms) * 1000);
}

esp_err_t Fpm10a::delete_owner() {
    if (!ready_) return ESP_ERR_INVALID_STATE;
    const std::array<std::uint8_t, 4> parameters{
        static_cast<std::uint8_t>(kOwnerTemplateId >> 8),
        static_cast<std::uint8_t>(kOwnerTemplateId),
        0,
        1,
    };
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kDeleteCharacter,
                                     parameters.data(),
                                     parameters.size(),
                                     response,
                                     response_size,
                                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    return response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                             : confirmation_error(response[0]);
}

esp_err_t Fpm10a::clear_database() {
    if (!ready_) return ESP_ERR_INVALID_STATE;
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kEmptyDatabase,
                                     nullptr,
                                     0,
                                     response,
                                     response_size,
                                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    return response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                             : confirmation_error(response[0]);
}

#if CONFIG_VAULT_TEST_HOOKS
esp_err_t Fpm10a::restore_factory_state_for_test() {
    if (!ready_) return ESP_ERR_INVALID_STATE;

    // El orden es deliberado: mientras NVS siga intacta, el controlador ya
    // autentico el sensor con la clave activa o pendiente. Primero se borran
    // las plantillas, despues se cambia la clave del modulo y solo al final se
    // elimina la copia local. Un corte antes del ultimo paso conserva una ruta
    // de recuperacion mediante la NVS existente.
    esp_err_t result = clear_database();
    if (result == ESP_OK) result = set_password(0);
    if (result == ESP_OK) result = verify_password(0);
    if (result != ESP_OK) return result;

    nvs_handle_t handle{};
    result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) result = nvs_erase_all(handle);
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    if (result != ESP_OK) return result;

    device_password_ = 0;
    password_protected_ = false;
    credentials_out_of_sync_ = false;
    external_session_ready_ = false;
    pending_password_ = 0;
    has_pending_password_ = false;
    pending_password_verified_ = false;
    return ESP_OK;
}
#endif

esp_err_t Fpm10a::set_baud_rate(const int baud_rate) {
    if (!driver_installed_ || baud_rate <= 0) return ESP_ERR_INVALID_ARG;
    const esp_err_t result = uart_set_baudrate(uart_port_, baud_rate);
    if (result == ESP_OK) {
        uart_flush_input(uart_port_);
        vTaskDelay(pdMS_TO_TICKS(30));
    }
    return result;
}

esp_err_t Fpm10a::probe_password(const std::uint32_t password,
                                 int& detected_baud,
                                 const int preferred_baud) {
    // Pruebe primero la velocidad confirmada en NVS. Las restantes permiten
    // recuperar credenciales desincronizadas o configuradas con otro valor.
    const std::array<int, 5> candidates{
        preferred_baud,
        CONFIG_VAULT_FPM10A_PRIMARY_BAUD,
        57'600,
        9'600,
        115'200,
    };
    esp_err_t last_result = ESP_ERR_NOT_FOUND;
    for (std::size_t index = 0; index < candidates.size(); ++index) {
        if (candidates[index] <= 0) continue;
        if (std::find(candidates.begin(), candidates.begin() + index,
                      candidates[index]) != candidates.begin() + index) {
            continue;
        }
        last_result = set_baud_rate(candidates[index]);
        if (last_result == ESP_OK) last_result = verify_password(password);
        if (last_result == ESP_OK) {
            detected_baud = candidates[index];
            return ESP_OK;
        }
    }
    return last_result;
}

esp_err_t Fpm10a::verify_password(const std::uint32_t password) {
    std::array<std::uint8_t, 4> parameters{};
    put_u32_be(parameters.data(), password);
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kVerifyPassword,
                                     parameters.data(),
                                     parameters.size(),
                                     response,
                                     response_size,
                                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    return response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                             : confirmation_error(response[0]);
}

esp_err_t Fpm10a::set_password(const std::uint32_t password) {
    std::array<std::uint8_t, 4> parameters{};
    put_u32_be(parameters.data(), password);
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    const esp_err_t result = command(kSetPassword,
                                     parameters.data(),
                                     parameters.size(),
                                     response,
                                     response_size,
                                     CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    if (result != ESP_OK) return result;
    return response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                             : confirmation_error(response[0]);
}

esp_err_t Fpm10a::capture_to_buffer(const std::uint8_t buffer_id,
                                    const std::int64_t deadline_us,
                                    const EnrollmentProgressCallback progress,
                                    void* const progress_context,
                                    const EnrollmentPhase phase,
                                    const CaptureObservationCallback observation,
                                    void* const observation_context) {
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    while (esp_timer_get_time() < deadline_us) {
        if (progress != nullptr && !progress(progress_context, phase)) {
            return ESP_ERR_INVALID_STATE;
        }
        const std::uint32_t get_image_timeout =
            std::min<std::uint32_t>(remaining_timeout_ms(deadline_us),
                                    CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
        if (get_image_timeout == 0) return ESP_ERR_TIMEOUT;
        esp_err_t result = command(kGetImage,
                                   nullptr,
                                   0,
                                   response,
                                   response_size,
                                   get_image_timeout);
        if (result != ESP_OK) return result;
        if (response_size < 1) return ESP_ERR_INVALID_RESPONSE;
        if (observation != nullptr) {
            const bool detected = response[0] != kConfirmationNoFinger;
            const bool keep_going = observation(observation_context, detected);
            if (!detected && !keep_going) return kCaptureCancelled;
        }
        if (response[0] == kConfirmationNoFinger) {
            vTaskDelay(pdMS_TO_TICKS(kPollDelayMs));
            continue;
        }
        if (response[0] != kConfirmationOk) return confirmation_error(response[0]);

        const std::uint32_t generate_timeout =
            std::min<std::uint32_t>(remaining_timeout_ms(deadline_us),
                                    CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
        if (generate_timeout == 0) return ESP_ERR_TIMEOUT;
        result = command(kGenerateCharacter,
                         &buffer_id,
                         1,
                         response,
                         response_size,
                         generate_timeout);
        if (result != ESP_OK) return result;
        return response_size < 1 ? ESP_ERR_INVALID_RESPONSE
                                 : confirmation_error(response[0]);
    }
    return ESP_ERR_TIMEOUT;
}

esp_err_t Fpm10a::wait_for_removal(
    const std::int64_t deadline_us,
    const EnrollmentProgressCallback progress,
    void* const progress_context) {
    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    while (esp_timer_get_time() < deadline_us) {
        if (progress != nullptr &&
            !progress(progress_context, EnrollmentPhase::WaitingRemoval)) {
            return ESP_ERR_INVALID_STATE;
        }
        const std::uint32_t get_image_timeout =
            std::min<std::uint32_t>(remaining_timeout_ms(deadline_us),
                                    CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
        if (get_image_timeout == 0) return ESP_ERR_TIMEOUT;
        const esp_err_t result = command(kGetImage,
                                         nullptr,
                                         0,
                                         response,
                                         response_size,
                                         get_image_timeout);
        if (result != ESP_OK) return result;
        if (response_size < 1) return ESP_ERR_INVALID_RESPONSE;
        if (response[0] == kConfirmationNoFinger) return ESP_OK;
        if (response[0] != kConfirmationOk) return confirmation_error(response[0]);
        vTaskDelay(pdMS_TO_TICKS(kPollDelayMs));
    }
    return ESP_ERR_TIMEOUT;
}

esp_err_t Fpm10a::command(
    const std::uint8_t instruction,
    const std::uint8_t* parameters,
    const std::size_t parameter_size,
    std::array<std::uint8_t, kMaximumResponse>& response,
    std::size_t& response_size,
    const std::uint32_t timeout_ms) {
    response.fill(0);
    response_size = 0;
    if (session_compatibility_enabled() && !external_session_ready_ &&
        instruction != kVerifyPassword && instruction != kSetPassword) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!driver_installed_ ||
        (parameters == nullptr && parameter_size != 0) ||
        parameter_size > protocol::kMaximumCommandParameters) {
        return ESP_ERR_INVALID_ARG;
    }

    std::array<std::uint8_t,
               12 + protocol::kMaximumCommandParameters> packet{};
    std::size_t packet_size = 0;
    esp_err_t result = protocol::build_command(instruction,
                                               parameters,
                                               parameter_size,
                                               packet.data(),
                                               packet.size(),
                                               packet_size);
    if (result != ESP_OK) return result;

    uart_flush_input(uart_port_);
    if (vault::testing::should_fail(
            vault::testing::FaultPoint::BeforeFpm10aCommand)) {
        return ESP_FAIL;
    }
    const int written = uart_write_bytes(uart_port_, packet.data(), packet_size);
    if (written != static_cast<int>(packet_size)) return ESP_FAIL;
    result = uart_wait_tx_done(uart_port_, pdMS_TO_TICKS(timeout_ms));
    if (result != ESP_OK) return result;

    std::array<std::uint8_t, 9> header{};
    result = read_exact(header.data(), header.size(), timeout_ms);
    if (result != ESP_OK) return result;
    last_instruction_ = instruction;
    last_response_header_ = header;
    result = protocol::validate_ack_header(header.data(),
                                           response.size(),
                                           response_size);
    if (result != ESP_OK) return result;
    result = read_exact(response.data(), response_size, timeout_ms);
    if (result != ESP_OK) return result;
    std::array<std::uint8_t, 2> checksum_bytes{};
    result = read_exact(checksum_bytes.data(), checksum_bytes.size(), timeout_ms);
    if (result != ESP_OK) return result;

    result = protocol::validate_ack_checksum(header.data(),
                                             response.data(),
                                             response_size,
                                             checksum_bytes.data());
    if (result == ESP_OK && vault::testing::should_fail(
                                vault::testing::FaultPoint::AfterFpm10aCommand)) {
        return ESP_FAIL;
    }
    return result;
}

esp_err_t Fpm10a::read_exact(std::uint8_t* output,
                             const std::size_t size,
                             const std::uint32_t timeout_ms) const {
    if (output == nullptr && size != 0) return ESP_ERR_INVALID_ARG;
    const TickType_t deadline =
        xTaskGetTickCount() + pdMS_TO_TICKS(timeout_ms);
    std::size_t received = 0;
    while (received < size) {
        const TickType_t now = xTaskGetTickCount();
        if (now >= deadline) return ESP_ERR_TIMEOUT;
        const int count = uart_read_bytes(uart_port_,
                                          output + received,
                                          size - received,
                                          deadline - now);
        if (count < 0) return ESP_FAIL;
        if (count == 0) return ESP_ERR_TIMEOUT;
        received += static_cast<std::size_t>(count);
    }
    return ESP_OK;
}

esp_err_t Fpm10a::read_system_parameters_with_timeout(
    const std::uint32_t timeout_ms,
    Fpm10aSystemParameters& parameters) {
    parameters = {};
    if (!ready_ || timeout_ms == 0) {
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kMaximumResponse> response{};
    std::size_t response_size = 0;
    esp_err_t result = command(kReadSystemParameters,
                               nullptr,
                               0,
                               response,
                               response_size,
                               timeout_ms);
    if (result != ESP_OK) {
        return result;
    }
    if (response_size != 17) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    if (response[0] != kConfirmationOk) {
        return confirmation_error(response[0]);
    }

    const std::uint16_t packet_length_code =
        get_u16_be(response.data() + 13);
    const std::uint16_t baud_factor = get_u16_be(response.data() + 15);
    const std::uint32_t device_address = get_u32_be(response.data() + 9);
    if (packet_length_code > 3 || baud_factor < 1 || baud_factor > 12 ||
        device_address != protocol::kDefaultAddress) {
        return ESP_ERR_INVALID_RESPONSE;
    }

    Fpm10aSystemParameters decoded{};
    decoded.status_register = get_u16_be(response.data() + 1);
    decoded.system_id = get_u16_be(response.data() + 3);
    decoded.capacity = get_u16_be(response.data() + 5);
    decoded.security_level = get_u16_be(response.data() + 7);
    decoded.device_address = device_address;
    decoded.packet_length_code =
        static_cast<std::uint8_t>(packet_length_code);
    decoded.packet_size = static_cast<std::uint16_t>(
        32U << decoded.packet_length_code);
    decoded.baud_factor = static_cast<std::uint8_t>(baud_factor);

    system_parameters_ = decoded;
    has_system_parameters_ = true;
    parameters = decoded;
    return ESP_OK;
}

esp_err_t Fpm10a::receive_character_data(
    const Fpm10aSystemParameters& parameters,
    std::uint8_t* output,
    const std::size_t output_capacity,
    std::size_t& output_size,
    const std::int64_t deadline_us) const {
    output_size = 0;
    if (output == nullptr || output_capacity < kExternalTemplateSize ||
        parameters.packet_size == 0 ||
        parameters.packet_size > protocol::kMaximumDataPayload) {
        return ESP_ERR_INVALID_ARG;
    }

    std::array<std::uint8_t, protocol::kMaximumDataPayload> payload{};
    std::array<std::uint8_t, 2> checksum{};
    std::size_t total = 0;
    bool complete = false;
    esp_err_t result = ESP_OK;
    while (result == ESP_OK && !complete) {
        std::array<std::uint8_t, 9> header{};
        std::uint32_t remaining = remaining_timeout_ms(deadline_us);
        result = remaining == 0
                     ? ESP_ERR_TIMEOUT
                     : read_exact(header.data(), header.size(), remaining);

        std::size_t payload_size = 0;
        bool is_end_packet = false;
        if (result == ESP_OK) {
            result = protocol::validate_data_header(header.data(),
                                                    payload.size(),
                                                    payload_size,
                                                    is_end_packet);
        }
        if (result == ESP_OK && payload_size != parameters.packet_size) {
            result = ESP_ERR_INVALID_SIZE;
        }
        if (result == ESP_OK &&
            (total + payload_size > kExternalTemplateSize ||
             (!is_end_packet &&
              total + payload_size >= kExternalTemplateSize) ||
             (is_end_packet &&
              total + payload_size != kExternalTemplateSize))) {
            result = ESP_ERR_INVALID_SIZE;
        }

        if (result == ESP_OK) {
            remaining = remaining_timeout_ms(deadline_us);
            result = remaining == 0
                         ? ESP_ERR_TIMEOUT
                         : read_exact(payload.data(), payload_size, remaining);
        }
        if (result == ESP_OK) {
            remaining = remaining_timeout_ms(deadline_us);
            result = remaining == 0
                         ? ESP_ERR_TIMEOUT
                         : read_exact(checksum.data(), checksum.size(), remaining);
        }
        if (result == ESP_OK) {
            result = protocol::validate_data_checksum(header.data(),
                                                      payload.data(),
                                                      payload_size,
                                                      checksum.data());
        }
        if (result == ESP_OK) {
            std::memcpy(output + total, payload.data(), payload_size);
            total += payload_size;
            complete = is_end_packet;
        }
        secure_zero(payload.data(), payload.size());
    }

    secure_zero(checksum.data(), checksum.size());
    if (result != ESP_OK || total != kExternalTemplateSize) {
        secure_zero(output, kExternalTemplateSize);
        return result == ESP_OK ? ESP_ERR_INVALID_SIZE : result;
    }
    output_size = total;
    return ESP_OK;
}

esp_err_t Fpm10a::send_character_data(
    const Fpm10aSystemParameters& parameters,
    const std::uint8_t* input,
    const std::size_t input_size,
    const std::int64_t deadline_us) const {
    if (input == nullptr || input_size != kExternalTemplateSize ||
        parameters.packet_size == 0 ||
        parameters.packet_size > protocol::kMaximumDataPayload ||
        input_size % parameters.packet_size != 0) {
        return ESP_ERR_INVALID_ARG;
    }

    for (std::size_t offset = 0; offset < input_size;
         offset += parameters.packet_size) {
        const bool last = offset + parameters.packet_size == input_size;
        const esp_err_t result = send_data_packet(
            last ? protocol::kEndDataPacket : protocol::kDataPacket,
            input + offset,
            parameters.packet_size,
            deadline_us);
        if (result != ESP_OK) {
            return result;
        }
    }
    return ESP_OK;
}

esp_err_t Fpm10a::send_data_packet(const std::uint8_t packet_type,
                                   const std::uint8_t* payload,
                                   const std::size_t payload_size,
                                   const std::int64_t deadline_us) const {
    std::array<std::uint8_t, 9 + protocol::kMaximumDataPayload + 2> packet{};
    std::size_t packet_size = 0;
    esp_err_t result = protocol::build_data_packet(packet_type,
                                                   payload,
                                                   payload_size,
                                                   packet.data(),
                                                   packet.size(),
                                                   packet_size);
    if (result == ESP_OK) {
        const int written =
            uart_write_bytes(uart_port_, packet.data(), packet_size);
        if (written != static_cast<int>(packet_size)) {
            result = ESP_FAIL;
        }
    }
    if (result == ESP_OK) {
        const std::uint32_t remaining = remaining_timeout_ms(deadline_us);
        if (remaining == 0) {
            result = ESP_ERR_TIMEOUT;
        } else {
            const TickType_t wait_ticks = std::max<TickType_t>(
                1, pdMS_TO_TICKS(remaining));
            result = uart_wait_tx_done(uart_port_, wait_ticks);
        }
    }
    secure_zero(packet.data(), packet.size());
    return result;
}

bool Fpm10a::valid_character_buffer(const CharacterBuffer buffer) {
    return buffer == CharacterBuffer::One || buffer == CharacterBuffer::Two;
}

std::uint32_t Fpm10a::remaining_timeout_ms(
    const std::int64_t deadline_us) {
    const std::int64_t remaining_us = deadline_us - esp_timer_get_time();
    if (remaining_us <= 0) {
        return 0;
    }
    const std::uint64_t rounded_ms =
        (static_cast<std::uint64_t>(remaining_us) + 999U) / 1000U;
    return rounded_ms > std::numeric_limits<std::uint32_t>::max()
               ? std::numeric_limits<std::uint32_t>::max()
               : static_cast<std::uint32_t>(rounded_ms);
}

void Fpm10a::secure_zero(void* data, const std::size_t size) {
    volatile auto* bytes = static_cast<volatile std::uint8_t*>(data);
    for (std::size_t index = 0; index < size; ++index) {
        bytes[index] = 0;
    }
}

esp_err_t Fpm10a::load_password_state(std::uint32_t& password,
                                      bool& has_active,
                                      std::uint32_t& pending,
                                      bool& has_pending,
                                      bool& pending_verified,
                                      int& saved_baud) const {
    password = 0;
    pending = 0;
    saved_baud = 0;
    has_active = false;
    has_pending = false;
    pending_verified = false;
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READONLY, &handle);
    if (result == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (result != ESP_OK) return result;

    result = nvs_get_u32(handle, kPasswordKey, &password);
    if (result == ESP_OK) has_active = true;
    else if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    std::uint8_t pending_flag = 0;
    if (result == ESP_OK) {
        const esp_err_t pending_result =
            nvs_get_u8(handle, kHasPendingKey, &pending_flag);
        if (pending_result != ESP_OK && pending_result != ESP_ERR_NVS_NOT_FOUND) {
            result = pending_result;
        }
    }
    if (result == ESP_OK && pending_flag > 1) result = ESP_ERR_INVALID_STATE;
    if (result == ESP_OK && pending_flag != 0) {
        result = nvs_get_u32(handle, kPendingKey, &pending);
        has_pending = result == ESP_OK;
    }
    std::uint8_t verified_flag = 0;
    if (result == ESP_OK && has_pending) {
        const esp_err_t verified_result =
            nvs_get_u8(handle, kPendingVerifiedKey, &verified_flag);
        if (verified_result != ESP_OK &&
            verified_result != ESP_ERR_NVS_NOT_FOUND) {
            result = verified_result;
        }
        pending_verified = verified_flag != 0;
        if (verified_flag > 1) result = ESP_ERR_INVALID_STATE;
    }
    std::int32_t stored_baud = 0;
    if (result == ESP_OK) {
        const esp_err_t baud_result = nvs_get_i32(handle, kBaudKey, &stored_baud);
        if (baud_result != ESP_OK && baud_result != ESP_ERR_NVS_NOT_FOUND) {
            result = baud_result;
        }
    }
    nvs_close(handle);
    saved_baud = stored_baud;
    return result;
}

esp_err_t Fpm10a::save_pending_password(const std::uint32_t password,
                                        const int baud_rate) const {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) result = nvs_set_u32(handle, kPendingKey, password);
    if (result == ESP_OK) result = nvs_set_u8(handle, kHasPendingKey, 1);
    if (result == ESP_OK) result = nvs_set_u8(handle, kPendingVerifiedKey, 0);
    if (result == ESP_OK) {
        result = nvs_erase_key(handle, kLegacyPendingPowerGuardKey);
        if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    }
    if (result == ESP_OK) result = nvs_set_i32(handle, kBaudKey, baud_rate);
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    return result;
}

esp_err_t Fpm10a::mark_pending_password_verified() const {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u8(handle, kPendingVerifiedKey, 1);
    }
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    return result;
}

esp_err_t Fpm10a::clear_pending_password() const {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) result = nvs_erase_key(handle, kPendingKey);
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) result = nvs_erase_key(handle, kHasPendingKey);
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) result = nvs_erase_key(handle, kPendingVerifiedKey);
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) {
        result = nvs_erase_key(handle, kLegacyPendingPowerGuardKey);
    }
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    return result;
}

}  // namespace vault::fingerprint
