/**
 * @file product_controller.hpp
 * @brief Orquestador del provisionamiento, autenticacion y operaciones locales.
 * @ingroup product
 */
#pragma once

#include "vault/product/quick_account_date.hpp"
#include "vault/product/backup_reminder.hpp"
#include "vault/product/rtc_lockout_timer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"

#include "vault/app/event_queue.hpp"
#include "vault/audit/audit_log.hpp"
#include "vault/auth/authentication_service.hpp"
#include "vault/biometric/biometric_authentication_service.hpp"
#include "vault/biometric/biometric_enrollment_service.hpp"
#include "vault/biometric/biometric_template_store.hpp"
#include "vault/backup/recovery_backup_format.hpp"
#include "vault/backup/recovery_configuration_store.hpp"
#include "vault/backup/recovery_enrollment_service.hpp"
#include "vault/backup/raw_sdspi_block_device.hpp"
#include "vault/backup/recovery_backup_store.hpp"
#include "vault/backup/recovery_restore_service.hpp"
#include "vault/backup/recovery_synchronization_service.hpp"
#include "vault/crypto/crypto_service.hpp"
#include "vault/fingerprint/fpm10a.hpp"
#include "vault/input/encoder_input.hpp"
#include "vault/led/status_led.hpp"
#include "vault/repository/account_repository.hpp"
#include "vault/repository/password_generator.hpp"
#include "vault/storage/eeprom24lc512.hpp"
#include "vault/ui/display.hpp"
#include "vault/usb/usb_composite.hpp"

namespace vault::product {

/**
 * @brief Punto de composicion del producto y de sus flujos interactivos.
 *
 * Inicializa los adaptadores de hardware, ejecuta el provisionamiento y
 * coordina autenticacion, sesiones, cuentas, respaldo y recuperacion.
 *
 * @security Las operaciones sensibles se realizan dentro de una sesion local
 * autenticada. lock_session() cierra la sesion y libera el material asociado.
 */
class ProductController final {
public:
    ProductController();

    ProductController(const ProductController&) = delete;
    ProductController& operator=(const ProductController&) = delete;

    /**
     * @brief Inicializa servicios, hardware y estado persistente del producto.
     * @return `ESP_OK` si el controlador queda listo para ejecutar run().
     */
    [[nodiscard]] esp_err_t initialize();

    /** @brief Ejecuta indefinidamente el bucle principal del producto. */
    [[noreturn]] void run();

private:
    enum class SetupStage : std::uint8_t {
        Empty = 0,
        MasterCreated = 1,
        VaultFormatted = 2,
        SensorSecured = 3,
        OwnerEnrolled = 4,
        Complete = 5,
        RecoveryDecisionMade = 6,
        PrimaryBiometricEnrolled = 7,
        ExternalBiometricMigration = 8,
    };

    enum class EditResult : std::uint8_t {
        Accepted,
        Cancelled,
        Error,
    };

    static constexpr std::uint32_t kSessionTimeoutMs = 120'000;
    static constexpr std::size_t kCancelled = SIZE_MAX;

    [[nodiscard]] esp_err_t load_product_state();
    [[nodiscard]] esp_err_t save_stage(SetupStage stage);
    [[nodiscard]] esp_err_t save_layout(vault::usb::KeyboardLayout layout);
    [[nodiscard]] esp_err_t set_recovery_pending(bool pending);
    [[nodiscard]] esp_err_t set_external_biometrics_ready(bool ready);
    [[nodiscard]] esp_err_t provision();
    [[nodiscard]] esp_err_t configure_recovery_key();
    [[nodiscard]] esp_err_t restore_from_recovery_media();
    [[nodiscard]] esp_err_t process_pending_recovery();
    [[nodiscard]] esp_err_t prepare_fingerprint_session();
    [[nodiscard]] bool authenticate();
    static void pbkdf2_progress(void* context, std::uint32_t iterations, bool starting);
    void show_lockout_countdown();
    void service_authentication_maintenance();
    [[nodiscard]] esp_err_t authenticate_fingerprint();
    [[nodiscard]] esp_err_t biometric_role_exists(
        vault::biometric::TemplateRole role,
        bool& exists);
    static bool external_enrollment_progress(
        void* context,
        vault::biometric::EnrollmentStage stage);
    static bool external_authentication_progress(
        void* context,
        vault::biometric::AuthenticationStage stage,
        vault::biometric::TemplateRole role);
    void session_loop();
    void lock_session();

    [[nodiscard]] EditResult edit_text(const char* title,
                                       char* output,
                                       std::size_t capacity,
                                       std::size_t minimum_length,
                                       bool masked,
                                       bool digits_only = false);
    [[nodiscard]] std::size_t choose(const char* title,
                                     const char* const* choices,
                                     std::size_t count,
                                     std::size_t initial = 0);
    [[nodiscard]] bool confirm(const char* question);
    void notice(const char* line0,
                const char* line1 = "",
                const char* line2 = "",
                const char* line3 = "PULSE PARA SEGUIR");
    [[nodiscard]] bool next_event(vault::domain::Event& event,
                                  bool session_timed);
    void mark_activity();

    void accounts_menu();
    // Draft stays local until explicit confirmation; always wiped on exit.
    void edit_account(std::size_t slot, vault::repository::Account& current);
    [[nodiscard]] esp_err_t write_edited_account(
        std::size_t slot, const vault::repository::Account& draft);
    [[nodiscard]] bool choose_edit_password_length(std::size_t& length);
    [[nodiscard]] static std::uint16_t account_edit_mask(
        const vault::repository::Account& before,
        const vault::repository::Account& after);
    /**
     * @brief Envia un campo confirmado y conserva la cuenta entre ambos pasos.
     * @details Tras enviar usuario, ofrece contrasena o volver. La contrasena
     * solo se envia con otra seleccion local y mientras la sesion siga activa.
     */
    void write_account_field(const vault::repository::Account& account,
                             bool username_first);
    void add_account();
    void add_normal_account();
    void add_quick_account();
    void load_backup_reminder(const std::uint8_t* vault_key);
    [[nodiscard]] esp_err_t write_new_account(
        std::size_t slot, const vault::repository::Account& account);
    void account_creation_finished(esp_err_t result);
    void offer_backup_reminder();
    [[nodiscard]] esp_err_t make_quick_account_name(
        const quick_account::Date& date, char* output, std::size_t capacity);
    void recovery_sd_backup_menu();
    void diagnostics_menu();
    void audit_menu();
    void audit_viewer();
    void record_event(vault::audit::Event event, esp_err_t result = ESP_OK,
                      vault::audit::Detail detail = vault::audit::Detail::None);
    void recovery_menu();
    // Usuario paginado sin temporizador propio; clave con limite absoluto de 30 s.
    void show_account_value(const char* value, bool password);
    void reveal_temporarily(const char* secret);
    [[nodiscard]] std::size_t choose_password_length();

    static void usb_disconnected(void* context);

    vault::crypto::CryptoService crypto_;
    vault::audit::AuditLog audit_;
    vault::storage::Eeprom24lc512Pair eeproms_;
    vault::repository::AccountRepository repository_;
    vault::repository::PasswordGenerator password_generator_;
    RtcLockoutTimer lockout_timer_;
    vault::auth::AuthenticationService authentication_;
    vault::biometric::BiometricTemplateStore biometric_store_;
    vault::fingerprint::Fpm10a fingerprint_;
    vault::biometric::BiometricEnrollmentService biometric_enrollment_;
    vault::biometric::BiometricAuthenticationService biometric_authentication_;
    vault::backup::RecoveryBackupFormat recovery_format_;
    vault::backup::RecoveryConfigurationStore recovery_configuration_;
    vault::backup::RecoveryEnrollmentService recovery_enrollment_;
    vault::backup::RawSdSpiBlockDevice recovery_sd_;
    vault::backup::RecoveryBackupStore recovery_backup_store_;
    vault::backup::RecoveryRestoreService recovery_restore_;
    vault::backup::RecoverySynchronizationService recovery_synchronization_;
    vault::usb::UsbComposite usb_;
    vault::app::EventQueue events_;
    vault::input::EncoderInput encoder_;
    vault::ui::Ssd1306Display display_;
    vault::led::StatusLed led_;
    BackupReminder backup_reminder_;
    esp_err_t backup_reminder_result_{ESP_OK};
    bool creation_uncertain_{false};
    bool edit_write_uncertain_{false};

    SetupStage stage_{SetupStage::Empty};
    vault::usb::KeyboardLayout layout_{
        vault::usb::KeyboardLayout::UnitedStates};
    bool recovery_pending_{false};
    bool external_biometrics_ready_{false};
    bool initialized_{false};
    std::uint32_t audit_unavailable_events_{0};
    bool session_active_{false};
    TickType_t last_activity_{0};
    bool authentication_capture_started_{false};
    bool authentication_cancel_available_{false};
    bool authentication_cancelled_{false};
    esp_err_t last_auth_persistence_result_{ESP_OK};
    esp_err_t last_auth_timer_result_{ESP_OK};
};

}  // namespace vault::product
