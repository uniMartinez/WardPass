/**
 * @file fpm10a.hpp
 * @brief Controlador UART del sensor FPM10A y transferencia de plantillas.
 * @ingroup hardware
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "driver/uart.h"
#include "esp_err.h"
#include "sdkconfig.h"

namespace vault::auth {
class AuthenticationService;
}

namespace vault::fingerprint {

/** @brief Resultado de Search para el flujo propietario heredado. */
struct MatchResult {
    bool matched{false};
    std::uint16_t template_id{UINT16_MAX};
    std::uint16_t score{0};
    std::uint8_t confirmation_code{0xFF};
};

/** @brief Identificador de los dos buffers de caracteres del sensor. */
enum class CharacterBuffer : std::uint8_t {
    One = 1,
    Two = 2,
};

/** @brief Campos decodificados de la respuesta ReadSysPara. */
struct Fpm10aSystemParameters {
    std::uint16_t status_register{};
    std::uint16_t system_id{};
    std::uint16_t capacity{};
    std::uint16_t security_level{};
    std::uint32_t device_address{};
    std::uint8_t packet_length_code{};
    std::uint16_t packet_size{};
    std::uint8_t baud_factor{};
};

/** @brief Resultado del comando Match entre CharBuffer1 y CharBuffer2. */
struct BufferMatchResult {
    bool matched{false};
    std::uint16_t score{0};
    std::uint8_t confirmation_code{0xFF};
};

/** @brief Etapas del enrolamiento interno heredado. */
enum class EnrollmentPhase : std::uint8_t {
    WaitingFirstSample,
    WaitingRemoval,
    WaitingSecondSample,
    CreatingModel,
    StoringModel,
    Complete,
};

/** @brief Observa GetImage: false solo cancela antes de detectar el dedo. */
using CaptureObservationCallback = bool (*)(void* context, bool finger_detected);
inline constexpr esp_err_t kCaptureCancelled = 0x7F01;

/** @brief Callback del enrolamiento heredado; `false` cancela. */
using EnrollmentProgressCallback = bool (*)(void* context,
                                             EnrollmentPhase phase);

#if CONFIG_VAULT_FPM10A_READ_ONLY_DIAGNOSTICS
struct FactoryPasswordProbe {
    bool accepted{false};
    int detected_baud{0};
    esp_err_t result{ESP_ERR_INVALID_STATE};
};
#endif

/**
 * @brief Controlador de comandos, credencial UART y plantillas del FPM10A.
 *
 * En modo estricto la inicializacion autentica la contrasena de comandos;
 * en compatibilidad la preparacion se difiere hasta aceptar la clave maestra.
 * La API externa usa UpChar, DownChar y Match sin guardar la plantilla mediante
 * Store en la base interna del sensor.
 *
 * @security Los buffers entregados a upload_character() contienen biometria en
 * claro y deben borrarse inmediatamente despues de cifrarlos.
 */
class Fpm10a final {
public:
    static constexpr std::uint16_t kOwnerTemplateId = 0;
    static constexpr std::size_t kExternalTemplateSize = 1536;

    Fpm10a() = default;
    ~Fpm10a();

    Fpm10a(const Fpm10a&) = delete;
    Fpm10a& operator=(const Fpm10a&) = delete;

    /**
     * @brief Inicializa UART y el diario de credenciales.
     * En compatibilidad difiere VerifyPwd/SetPwd hasta aceptar la clave maestra.
     */
    [[nodiscard]] esp_err_t initialize();
    /** @return `true` si la inicializacion termino; no implica sesion externa. */
    [[nodiscard]] bool ready() const;
    [[nodiscard]] static constexpr bool session_compatibility_enabled() {
#if CONFIG_VAULT_FPM10A_SESSION_COMPATIBILITY
        return true;
#else
        return false;
#endif
    }
    /** @return Verificacion UART de esta alimentacion, no persistencia ni identidad. */
    [[nodiscard]] bool external_session_ready() const;
    /**
     * @brief Prepara UART solo en estado PasswordAccepted.
     * En compatibilidad recupera la credencial sin borrar plantillas. En modo
     * estricto conserva el bloqueo por pendiente/desincronizacion.
     */
    [[nodiscard]] esp_err_t prepare_external_session(
        const vault::auth::AuthenticationService& authentication);
    /** @brief Revoca el permiso local al cerrar la sesion del usuario. */
    void invalidate_external_session();
    /**
     * @return `true` si la contrasena aceptada no coincide con la transicion
     * activa o verificada de NVS. No identifica por si sola un cambio fisico.
     */
    [[nodiscard]] bool credentials_out_of_sync() const;
    /** @return Indica una activacion pendiente; no certifica persistencia ni sesion. */
    [[nodiscard]] bool password_activation_pending() const;
    /** @return Observacion de fabrica tras fallar una credencial conocida/verificada. */
    [[nodiscard]] bool password_persistence_failed() const;
    [[nodiscard]] int baud_rate() const;
    [[nodiscard]] std::uint8_t last_instruction() const;
    [[nodiscard]] const std::array<std::uint8_t, 9>& last_response_header() const;

#if CONFIG_VAULT_FPM10A_READ_ONLY_DIAGNOSTICS
    // Ejecuta VerifyPwd con la contrasena de fabrica y restaura el baud que
    // estaba activo. No ejecuta SetPwd ni modifica NVS o las plantillas.
    [[nodiscard]] esp_err_t probe_factory_password_for_diagnostic(
        FactoryPasswordProbe& probe);
#endif

#if CONFIG_VAULT_FPM10A_PASSWORD_PERSISTENCE_TEST
    // Operacion exclusiva de banco. Reaplica una clave no nula que ya existe
    // en NVS, espera la escritura interna del modulo y ejecuta VerifyPwd.
    // No cambia NVS ni las plantillas del sensor.
    [[nodiscard]] esp_err_t apply_active_password_for_persistence_test(
        std::uint32_t active_password);
#endif

    /**
     * @brief Sustituye la contrasena de fabrica mediante una transaccion NVS.
     * @return `ESP_OK` si el modulo acepto la credencial activa o pendiente.
     */
    [[nodiscard]] esp_err_t provision_device_password();

    /** @brief Consulta el slot propietario del flujo heredado. */
    [[nodiscard]] esp_err_t owner_enrolled(bool& enrolled);
    /** @brief Enrola en el slot propietario interno del flujo heredado. */
    [[nodiscard]] esp_err_t enroll_owner(
        std::uint32_t timeout_ms,
        EnrollmentProgressCallback progress = nullptr,
        void* progress_context = nullptr);
    /** @brief Ejecuta Search sobre el slot propietario del flujo heredado. */
    [[nodiscard]] esp_err_t match_owner(std::uint32_t timeout_ms,
                                        MatchResult& match);
    /** @brief Lee el perfil operativo usado para validar compatibilidad FPT2. */
    [[nodiscard]] esp_err_t read_system_parameters(
        Fpm10aSystemParameters& parameters,
        std::uint32_t timeout_ms =
            CONFIG_VAULT_FPM10A_COMMAND_TIMEOUT_MS);
    /** @brief Captura una imagen y genera caracteristicas en el buffer elegido. */
    [[nodiscard]] esp_err_t capture_character(
        CharacterBuffer buffer,
        std::uint32_t timeout_ms,
        CaptureObservationCallback observation = nullptr,
        void* observation_context = nullptr);
    /** @brief Combina las caracteristicas de ambos buffers mediante RegModel. */
    [[nodiscard]] esp_err_t register_model(std::uint32_t timeout_ms);
    /** @brief Exporta exactamente una plantilla mediante UpChar. */
    [[nodiscard]] esp_err_t upload_character(
        CharacterBuffer buffer,
        std::uint8_t* output,
        std::size_t output_capacity,
        std::size_t& output_size,
        std::uint32_t timeout_ms);
    /** @brief Importa una plantilla completa mediante DownChar. */
    [[nodiscard]] esp_err_t download_character(
        CharacterBuffer buffer,
        const std::uint8_t* input,
        std::size_t input_size,
        std::uint32_t timeout_ms);
    /** @brief Compara directamente ambos buffers mediante Match. */
    [[nodiscard]] esp_err_t match_character_buffers(
        BufferMatchResult& match,
        std::uint32_t timeout_ms);
    /** @brief Espera hasta que el sensor informe ausencia de dedo. */
    [[nodiscard]] esp_err_t wait_until_removed(std::uint32_t timeout_ms);
    /** @brief Borra el slot propietario heredado. */
    [[nodiscard]] esp_err_t delete_owner();
    /** @brief Vacia la base interna de plantillas del sensor. */
    [[nodiscard]] esp_err_t clear_database();

#if CONFIG_VAULT_TEST_HOOKS
    // Operacion destructiva exclusiva de aplicaciones de banco. Borra las
    // plantillas, restaura la contrasena de comandos a cero y elimina el
    // estado de contrasena del namespace NVS del sensor.
    [[nodiscard]] esp_err_t restore_factory_state_for_test();
#endif

private:
    struct SessionPort;
    static constexpr std::size_t kMaximumResponse = 32;

    [[nodiscard]] esp_err_t set_baud_rate(int baud_rate);
    [[nodiscard]] esp_err_t probe_password(std::uint32_t password,
                                           int& detected_baud,
                                           int preferred_baud = 0);
    [[nodiscard]] esp_err_t verify_password(std::uint32_t password);
    [[nodiscard]] esp_err_t set_password(std::uint32_t password);
    [[nodiscard]] esp_err_t capture_to_buffer(
        std::uint8_t buffer_id,
        std::int64_t deadline_us,
        EnrollmentProgressCallback progress = nullptr,
        void* progress_context = nullptr,
        EnrollmentPhase phase = EnrollmentPhase::WaitingFirstSample,
        CaptureObservationCallback observation = nullptr,
        void* observation_context = nullptr);
    [[nodiscard]] esp_err_t wait_for_removal(
        std::int64_t deadline_us,
        EnrollmentProgressCallback progress = nullptr,
        void* progress_context = nullptr);
    [[nodiscard]] esp_err_t command(
        std::uint8_t instruction,
        const std::uint8_t* parameters,
        std::size_t parameter_size,
        std::array<std::uint8_t, kMaximumResponse>& response,
        std::size_t& response_size,
        std::uint32_t timeout_ms);
    [[nodiscard]] esp_err_t read_exact(std::uint8_t* output,
                                       std::size_t size,
                                       std::uint32_t timeout_ms) const;
    [[nodiscard]] esp_err_t read_system_parameters_with_timeout(
        std::uint32_t timeout_ms,
        Fpm10aSystemParameters& parameters);
    [[nodiscard]] esp_err_t receive_character_data(
        const Fpm10aSystemParameters& parameters,
        std::uint8_t* output,
        std::size_t output_capacity,
        std::size_t& output_size,
        std::int64_t deadline_us) const;
    [[nodiscard]] esp_err_t send_character_data(
        const Fpm10aSystemParameters& parameters,
        const std::uint8_t* input,
        std::size_t input_size,
        std::int64_t deadline_us) const;
    [[nodiscard]] esp_err_t send_data_packet(
        std::uint8_t packet_type,
        const std::uint8_t* payload,
        std::size_t payload_size,
        std::int64_t deadline_us) const;
    [[nodiscard]] static bool valid_character_buffer(CharacterBuffer buffer);
    [[nodiscard]] static std::uint32_t remaining_timeout_ms(
        std::int64_t deadline_us);
    static void secure_zero(void* data, std::size_t size);
    [[nodiscard]] esp_err_t load_password_state(std::uint32_t& password,
                                                 bool& has_active,
                                                 std::uint32_t& pending,
                                                 bool& has_pending,
                                                 bool& pending_verified,
                                                 int& saved_baud) const;
    [[nodiscard]] esp_err_t save_pending_password(std::uint32_t password,
                                                  int baud_rate) const;
    [[nodiscard]] esp_err_t mark_pending_password_verified() const;
    [[nodiscard]] esp_err_t clear_pending_password() const;

    uart_port_t uart_port_{UART_NUM_1};
    std::uint32_t device_password_{0};
    int baud_rate_{0};
    bool driver_installed_{false};
    bool password_protected_{false};
    bool credentials_out_of_sync_{false};
    bool password_persistence_failed_{false};
    std::uint32_t pending_password_{0};
    bool has_pending_password_{false};
    bool pending_password_verified_{false};
    bool ready_{false};
    bool external_session_ready_{false};
    std::uint8_t last_instruction_{0};
    std::array<std::uint8_t, 9> last_response_header_{};
    Fpm10aSystemParameters system_parameters_{};
    bool has_system_parameters_{false};
};

}  // namespace vault::fingerprint
