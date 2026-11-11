/**
 * @file product_controller.cpp
 * @brief Implementacion de los flujos interactivos y del ciclo del producto.
 * @details Compone servicios, conserva las etapas reanudables y mantiene el
 * material sensible dentro de los limites de cada operacion.
 */
#include "vault/product/product_controller.hpp"
#include "vault/product/audit_clock.hpp"
#include "esp_log.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

#include "esp_heap_caps.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/task.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "vault/crypto/pbkdf2_policy.hpp"

#include "vault/domain/event.hpp"
#include "vault/editor/text_editor.hpp"

namespace vault::product {
namespace {

struct WipeOnExit {
    void* data; std::size_t size;
    ~WipeOnExit() { vault::crypto::CryptoService::secure_zero(data, size); }
};

constexpr char kProductNamespace[] = "vault_product";
constexpr char kStageKey[] = "stage";
constexpr char kLayoutKey[] = "layout";
constexpr char kRecoveryKey[] = "recovery";
constexpr char kBiometricProfileKey[] = "bio_profile";
constexpr std::uint8_t kExternalBiometricProfileVersion = 1;
constexpr std::size_t kEditorPreview = 18;
constexpr std::size_t kEditorMaximumCapacity = 160;

const vault::backup::SdSpiPinMap* recovery_sdspi_pin_map() {
#if defined(CONFIG_VAULT_RECOVERY_SDSPI_PRODUCT)
    return &vault::backup::kProductSdSpiPins;
#else
    return nullptr;
#endif
}

std::uint8_t* allocate_sensitive_buffer(const std::size_t size) {
    auto* buffer = static_cast<std::uint8_t*>(
        heap_caps_malloc(size, MALLOC_CAP_8BIT | MALLOC_CAP_SPIRAM));
    if (buffer == nullptr) {
        buffer = static_cast<std::uint8_t*>(
            heap_caps_malloc(size, MALLOC_CAP_8BIT));
    }
    return buffer;
}

void wipe_and_free(std::uint8_t* const buffer, const std::size_t size) {
    if (buffer == nullptr) {
        return;
    }
    vault::crypto::CryptoService::secure_zero(buffer, size);
    heap_caps_free(buffer);
}


void copy_text(char* destination,
               const std::size_t capacity,
               const char* source) {
    if (destination == nullptr || capacity == 0) {
        return;
    }
    if (source == nullptr) {
        destination[0] = '\0';
        return;
    }
    const std::size_t length = std::min(capacity - 1, std::strlen(source));
    std::memmove(destination, source, length);
    destination[length] = '\0';
}

void editor_character_label(const char character,
                            char* output,
                            const std::size_t capacity) {
    if (character == ' ') {
        copy_text(output, capacity, "SP");
    } else if (capacity >= 2) {
        output[0] = character;
        output[1] = '\0';
    }
}

void format_character_carousel(const vault::editor::TextEditorState& editor,
                               char* output,
                               const std::size_t capacity) {
    char previous[3]{};
    char selected[3]{};
    char next[3]{};
    editor_character_label(editor.previous_character(), previous, sizeof(previous));
    editor_character_label(editor.selected_character(), selected, sizeof(selected));
    editor_character_label(editor.next_character(), next, sizeof(next));
    std::snprintf(output,
                  capacity,
                  "%s %s [%s] %s",
                  editor.mode_label(),
                  previous,
                  selected,
                  next);
}

void format_action_carousel(const vault::editor::TextEditorState& editor,
                            char* output,
                            const std::size_t capacity) {
    std::snprintf(output,
                  capacity,
                  "%s [%s] %s",
                  editor.action_label(editor.previous_action()),
                  editor.action_label(editor.selected_action()),
                  editor.action_label(editor.next_action()));
}

}  // namespace

ProductController::ProductController()
    : repository_(eeproms_, crypto_),
      password_generator_(crypto_),
      authentication_(crypto_),
      biometric_store_(crypto_),
      biometric_enrollment_(authentication_, fingerprint_, biometric_store_),
      biometric_authentication_(authentication_, fingerprint_, biometric_store_),
      recovery_format_(crypto_),
      recovery_configuration_(crypto_, recovery_format_),
      recovery_enrollment_(crypto_, recovery_format_, recovery_configuration_),
      recovery_backup_store_(recovery_sd_, crypto_),
      recovery_restore_(recovery_backup_store_, recovery_configuration_,
                        repository_, authentication_),
      recovery_synchronization_(recovery_backup_store_,
                                recovery_configuration_, repository_,
                                authentication_),
      encoder_(events_) {}

/**
 * @details Inicializa adaptadores en un orden fijo y detiene la secuencia ante
 * el primer error. El fallo se refleja en LED, auditoria y display antes de
 * devolverlo al punto de entrada.
 */
esp_err_t ProductController::initialize() {
    if (initialized_) {
        return ESP_ERR_INVALID_STATE;
    }
    // NVS ya esta disponible. Si la auditoria falla, se conservan sus datos.
    const esp_err_t audit_result = audit_.initialize();
    if (audit_result != ESP_OK) ESP_LOGW("audit", "Inicio: %s", esp_err_to_name(audit_result));
    esp_err_t result = led_.initialize();
    if (result == ESP_OK) {
        led_.set(vault::led::Status::Authenticating);
        result = display_.initialize();
    }
    if (result == ESP_OK) {
        crypto_.set_pbkdf2_observer(pbkdf2_progress, this);
        result = crypto_.initialize();
    }
    if (result == ESP_OK) audit_.set_clock(read_audit_clock);
    if (result == ESP_OK) {
        authentication_.set_lockout_timer(&lockout_timer_);
        result = authentication_.initialize();
    }
    if (result == ESP_OK) result = biometric_store_.initialize();
    if (result == ESP_OK) result = load_product_state();
    if (result == ESP_OK) result = eeproms_.initialize();
    if (result == ESP_OK) result = fingerprint_.initialize();
    if (result == ESP_OK) result = usb_.initialize();
    if (result == ESP_OK) result = encoder_.initialize();
    if (result != ESP_OK) {
        led_.set(vault::led::Status::Error);
        record_event(vault::audit::Event::HardwareFailure,
                                        result);
        display_.render_lines("AUTOPRUEBA FALLA",
                              esp_err_to_name(result),
                              "DATOS BLOQUEADOS",
                              "REVISE HARDWARE");
        return result;
    }

    usb_.set_keyboard_layout(layout_);
    usb_.set_disconnect_callback(usb_disconnected, this);
    initialized_ = true;
    return ESP_OK;
}

/**
 * @details Reanuda primero una recuperacion o provisionamiento pendiente. Una
 * vez completo, alterna entre el estado bloqueado y sesiones autenticadas.
 */
[[noreturn]] void ProductController::run() {
    if (!initialized_) {
        while (true) vTaskDelay(portMAX_DELAY);
    }

    if (recovery_pending_) {
        while (process_pending_recovery() != ESP_OK) {
            notice("RECUPERACION", "REVISE EL FPM10A", "Y REINTENTE");
        }
    }
    while (stage_ == SetupStage::Complete &&
           !external_biometrics_ready_) {
        const esp_err_t result =
            save_stage(SetupStage::ExternalBiometricMigration);
        if (result != ESP_OK) {
            notice("MIGRACION PENDIENTE",
                   esp_err_to_name(result),
                   "SE CONSERVA ESTADO");
        }
    }
    while (stage_ != SetupStage::Complete) {
        const esp_err_t result = provision();
        if (result != ESP_OK) {
            led_.set(vault::led::Status::Error);
            notice("CONFIG INCOMPLETA", esp_err_to_name(result), "SE CONSERVA ESTADO");
        }
    }

    while (true) {
        lock_session();
        const char* choices[]{"DESBLOQUEAR", "RECUPERACION"};
        const std::size_t selected = choose("GESTOR BLOQUEADO", choices, 2);
        if (selected == 0 && authenticate()) {
            session_loop();
        } else if (selected == 1) {
            recovery_menu();
        }
    }
}

/**
 * @details Reconstruye etapa, teclado, recuperacion y perfil biometrico desde
 * NVS, valida sus rangos y rechaza combinaciones incompatibles con el registro
 * de autenticacion existente.
 */
esp_err_t ProductController::load_product_state() {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kProductNamespace, NVS_READONLY, &handle);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        if (authentication_.configured()) {
            bool recovery_exists = false;
            result = recovery_configuration_.record_exists(recovery_exists);
            if (result != ESP_OK || !recovery_exists) {
                return result == ESP_OK ? ESP_ERR_INVALID_STATE : result;
            }
            stage_ = SetupStage::VaultFormatted;
        }
        return ESP_OK;
    }
    if (result != ESP_OK) return result;

    std::uint8_t raw_stage = 0;
    std::uint8_t raw_layout = 0;
    std::uint8_t raw_recovery = 0;
    std::uint8_t raw_biometric_profile = 0;
    result = nvs_get_u8(handle, kStageKey, &raw_stage);
    if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
    if (result == ESP_OK) {
        const esp_err_t layout_result = nvs_get_u8(handle, kLayoutKey, &raw_layout);
        if (layout_result != ESP_OK && layout_result != ESP_ERR_NVS_NOT_FOUND) {
            result = layout_result;
        }
    }
    if (result == ESP_OK) {
        const esp_err_t recovery_result =
            nvs_get_u8(handle, kRecoveryKey, &raw_recovery);
        if (recovery_result != ESP_OK &&
            recovery_result != ESP_ERR_NVS_NOT_FOUND) {
            result = recovery_result;
        }
    }
    if (result == ESP_OK) {
        const esp_err_t biometric_result =
            nvs_get_u8(handle, kBiometricProfileKey,
                       &raw_biometric_profile);
        if (biometric_result != ESP_OK &&
            biometric_result != ESP_ERR_NVS_NOT_FOUND) {
            result = biometric_result;
        }
    }
    nvs_close(handle);
    if (result != ESP_OK ||
        raw_stage >
            static_cast<std::uint8_t>(SetupStage::ExternalBiometricMigration) ||
        raw_biometric_profile > kExternalBiometricProfileVersion ||
        raw_layout > static_cast<std::uint8_t>(vault::usb::KeyboardLayout::LatinAmericanSpanish)) {
        return result == ESP_OK ? ESP_ERR_INVALID_STATE : result;
    }
    stage_ = static_cast<SetupStage>(raw_stage);
    layout_ = static_cast<vault::usb::KeyboardLayout>(raw_layout);
    recovery_pending_ = raw_recovery != 0;
    external_biometrics_ready_ =
        raw_biometric_profile == kExternalBiometricProfileVersion;
    if (stage_ == SetupStage::Empty && authentication_.configured()) {
        bool recovery_exists = false;
        result = recovery_configuration_.record_exists(recovery_exists);
        if (result != ESP_OK || !recovery_exists) {
            return result == ESP_OK ? ESP_ERR_INVALID_STATE : result;
        }
        stage_ = SetupStage::VaultFormatted;
    }
    if ((stage_ == SetupStage::Empty) != !authentication_.configured()) {
        return ESP_ERR_INVALID_STATE;
    }
    return ESP_OK;
}

esp_err_t ProductController::save_stage(const SetupStage stage) {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kProductNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u8(handle, kStageKey, static_cast<std::uint8_t>(stage));
    }
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    if (result == ESP_OK) stage_ = stage;
    return result;
}

esp_err_t ProductController::save_layout(
    const vault::usb::KeyboardLayout layout) {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kProductNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u8(handle, kLayoutKey, static_cast<std::uint8_t>(layout));
    }
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    if (result == ESP_OK) {
        layout_ = layout;
        usb_.set_keyboard_layout(layout);
    }
    return result;
}

esp_err_t ProductController::set_recovery_pending(const bool pending) {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kProductNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u8(handle, kRecoveryKey, pending ? 1 : 0);
    }
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    if (result == ESP_OK) recovery_pending_ = pending;
    return result;
}

esp_err_t ProductController::set_external_biometrics_ready(const bool ready) {
    nvs_handle_t handle{};
    esp_err_t result = nvs_open(kProductNamespace, NVS_READWRITE, &handle);
    if (result == ESP_OK) {
        result = nvs_set_u8(handle,
                            kBiometricProfileKey,
                            ready ? kExternalBiometricProfileVersion : 0);
    }
    if (result == ESP_OK) result = nvs_commit(handle);
    if (handle != 0) nvs_close(handle);
    if (result == ESP_OK) external_biometrics_ready_ = ready;
    return result;
}

/**
 * @details Ejecuta solo las etapas aun no persistidas. Cada avance se publica
 * en NVS despues de completar y verificar la operacion asociada; las claves y
 * contrasenas temporales se limpian antes de retornar.
 */
esp_err_t ProductController::provision() {
    led_.set(vault::led::Status::Authenticating);
    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        confirmation{};

    esp_err_t result = ESP_OK;
    if (stage_ == SetupStage::Empty && recovery_sdspi_pin_map() != nullptr) {
        const char* initial_choices[]{"CREAR NUEVO", "RESTAURAR MICROSD"};
        const std::size_t selected =
            choose("PRIMER INICIO", initial_choices, 2);
        if (selected == kCancelled) {
            return ESP_ERR_INVALID_STATE;
        }
        if (selected == 1) {
            result = restore_from_recovery_media();
            if (result != ESP_OK) {
                return result;
            }
        }
    }
    if (stage_ == SetupStage::Empty) {
        notice("PRIMER INICIO", "CREE CLAVE MAESTRA", "2X ABRE ACCIONES");
        if (edit_text("CLAVE MAESTRA", password.data(), password.size(), 12, true) !=
                EditResult::Accepted ||
            edit_text("REPITA CLAVE", confirmation.data(), confirmation.size(), 12, true) !=
                EditResult::Accepted ||
            std::strcmp(password.data(), confirmation.data()) != 0) {
            result = ESP_ERR_INVALID_STATE;
        } else {
            result = authentication_.create_master_password(password.data(),
                                                            std::strlen(password.data()));
        }
        if (result == ESP_OK) result = save_stage(SetupStage::MasterCreated);
    } else {
        if (edit_text("CLAVE PARA SEGUIR", password.data(), password.size(), 1, true) !=
            EditResult::Accepted) {
            result = ESP_ERR_INVALID_STATE;
        } else {
            result = authentication_.verify_master_password(
                password.data(), std::strlen(password.data()));
        }
    }
    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    vault::crypto::CryptoService::secure_zero(confirmation.data(), confirmation.size());
    if (result != ESP_OK) return result;

    if (!external_biometrics_ready_ &&
        (stage_ == SetupStage::OwnerEnrolled ||
         stage_ == SetupStage::RecoveryDecisionMade)) {
        result = save_stage(SetupStage::ExternalBiometricMigration);
        if (result != ESP_OK) return result;
    }

    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    result = authentication_.copy_setup_vault_key(vault_key.data());
    if (result == ESP_OK && stage_ == SetupStage::MasterCreated) {
        display_.render_lines("INICIALIZANDO", "EEPROM 0X50", "EEPROM 0X51", "NO DESCONECTE");
        result = repository_.format_new(vault_key.data());
        if (result != ESP_OK) {
            const auto diagnostic = eeproms_.last_diagnostic();
            const auto health = eeproms_.health();
            const char copy = diagnostic.copy == vault::storage::EepromCopy::Primary
                                  ? 'P'
                                  : 'B';
            const auto verification =
                repository_.last_verification_diagnostic();
            if (result == ESP_ERR_INVALID_CRC && verification.available) {
                char crc_line[22]{};
                char comparison_line[22]{};
                char state_line[22]{};
                char location_line[22]{};
                if (verification.first_mismatch == 0xFFFF) {
                    std::snprintf(crc_line, sizeof(crc_line), "CRC DECODIFICA");
                } else {
                    std::snprintf(crc_line,
                                  sizeof(crc_line),
                                  "CRC OFF %04X",
                                  verification.first_mismatch);
                }
                std::snprintf(comparison_line,
                              sizeof(comparison_line),
                              "ANT%d IG%d HDR%d",
                              verification.before_valid ? 1 : 0,
                              verification.readback_unchanged ? 1 : 0,
                              verification.header_matches ? 1 : 0);
                std::snprintf(state_line,
                              sizeof(state_line),
                              "FF%d Z%d WP%d",
                              verification.all_ff ? 1 : 0,
                              verification.all_zero ? 1 : 0,
                              eeproms_.last_write_enable_level(diagnostic.copy));
                std::snprintf(location_line,
                              sizeof(location_line),
                              "%c DIR %04X",
                              copy,
                              diagnostic.address);
                display_.render_lines(crc_line,
                                      comparison_line,
                                      state_line,
                                      location_line);
                while (true) {
                    vTaskDelay(portMAX_DELAY);
                }
            }
            char operation = 'N';
            if (diagnostic.operation ==
                vault::storage::EepromDiagnosticOperation::Read) {
                operation = 'R';
            } else if (diagnostic.operation ==
                       vault::storage::EepromDiagnosticOperation::Write) {
                operation = 'W';
            } else if (diagnostic.operation ==
                       vault::storage::EepromDiagnosticOperation::AckPoll) {
                operation = 'A';
            }
            char error_line[22]{};
            char operation_line[22]{};
            char address_line[22]{};
            char health_line[22]{};
            std::snprintf(error_line,
                          sizeof(error_line),
                          "EEP ERR %04X",
                          static_cast<unsigned>(result));
            std::snprintf(operation_line,
                          sizeof(operation_line),
                          "COPIA %c OP %c",
                          copy,
                          operation);
            std::snprintf(address_line,
                          sizeof(address_line),
                          "DIR %04X",
                          diagnostic.address);
            std::snprintf(health_line,
                          sizeof(health_line),
                          "P%d B%d",
                          health.primary_present ? 1 : 0,
                          health.backup_present ? 1 : 0);
            display_.render_lines(error_line,
                                  operation_line,
                                  address_line,
                                  health_line);
            while (true) {
                vTaskDelay(portMAX_DELAY);
            }
        }
        if (result == ESP_OK) result = save_stage(SetupStage::VaultFormatted);
    }
    vault::crypto::CryptoService::secure_zero(vault_key.data(), vault_key.size());
    repository_.unmount();
    if (result != ESP_OK) return result;

    while (stage_ == SetupStage::VaultFormatted ||
           stage_ == SetupStage::ExternalBiometricMigration) {
        display_.render_lines("PREPARANDO FPM10A", "PROTEGIENDO UART", "BORRANDO BASE", "ESPERE");
        result = set_external_biometrics_ready(false);
        if (result == ESP_OK) result = prepare_fingerprint_session();
        if (result == ESP_OK) {
            display_.render_lines("ALTA O MIGRACION", "BORRANDO BASE",
                                  "ENROLE DOS HUELLAS", "ESPERE");
        }
        if (result == ESP_OK) result = fingerprint_.clear_database();
        if (result == ESP_OK) result = biometric_store_.erase_all();
        if (result == ESP_OK) result = save_stage(SetupStage::SensorSecured);
        if (result == ESP_ERR_INVALID_RESPONSE) {
            const auto& header = fingerprint_.last_response_header();
            char command[22]{};
            char bytes0[22]{};
            char bytes1[22]{};
            char bytes2[22]{};
            std::snprintf(command,
                          sizeof(command),
                          "FPM CMD %02X",
                          fingerprint_.last_instruction());
            std::snprintf(bytes0,
                          sizeof(bytes0),
                          "%02X %02X %02X",
                          header[0],
                          header[1],
                          header[2]);
            std::snprintf(bytes1,
                          sizeof(bytes1),
                          "%02X %02X %02X",
                          header[3],
                          header[4],
                          header[5]);
            std::snprintf(bytes2,
                          sizeof(bytes2),
                          "%02X %02X %02X",
                          header[6],
                          header[7],
                          header[8]);
            notice(command, bytes0, bytes1, bytes2);
        }
        if (result != ESP_OK && !confirm("REINTENTAR SENSOR?")) return result;
    }

    while (stage_ == SetupStage::SensorSecured ||
           stage_ == SetupStage::PrimaryBiometricEnrolled) {
        // Reanudar no implica borrar: una perdida de credencial UART no
        // invalida por si sola el rol principal ya comprometido en bio_tpl.
        result = prepare_fingerprint_session();
        if (result != ESP_OK) return result;

        if (stage_ == SetupStage::SensorSecured) {
            bool primary_exists = false;
            result = biometric_role_exists(vault::biometric::TemplateRole::Primary,
                                           primary_exists);
            if (result == ESP_OK && !primary_exists) {
                notice("HUELLA PRINCIPAL",
                       "SIGA LAS MUESTRAS",
                       "INCLUYE CONTROL");
                vault::biometric::ExternalEnrollmentResult enrollment{};
                result = biometric_enrollment_.enroll(
                    vault::biometric::TemplateRole::Primary,
                    false,
                    enrollment,
                    external_enrollment_progress,
                    this);
            }
            if (result == ESP_OK) {
                result = save_stage(SetupStage::PrimaryBiometricEnrolled);
            }
            if (result != ESP_OK && !confirm("REINTENTAR PRINCIPAL?")) {
                return result;
            }
        }

        if (result == ESP_OK &&
            stage_ == SetupStage::PrimaryBiometricEnrolled) {
            bool backup_exists = false;
            result = biometric_role_exists(vault::biometric::TemplateRole::Backup,
                                           backup_exists);
            if (result == ESP_OK && !backup_exists) {
                notice("HUELLA DE RESPALDO",
                       "USE OTRO DEDO",
                       "SIGA LAS MUESTRAS");
                vault::biometric::ExternalEnrollmentResult enrollment{};
                result = biometric_enrollment_.enroll(
                    vault::biometric::TemplateRole::Backup,
                    false,
                    enrollment,
                    external_enrollment_progress,
                    this);
            }
            if (result == ESP_OK) {
                result = set_external_biometrics_ready(true);
            }
            if (result == ESP_OK) {
                result = save_stage(SetupStage::OwnerEnrolled);
            }
            if (result != ESP_OK && !confirm("REINTENTAR RESPALDO?")) {
                return result;
            }
        }
    }

    if (stage_ == SetupStage::OwnerEnrolled) {
        bool recovery_exists = false;
        result = recovery_configuration_.record_exists(recovery_exists);
        if (result == ESP_OK && !recovery_exists) {
            const char* recovery_choices[]{"CONFIGURAR", "OMITIR"};
            const std::size_t selected =
                choose("RESPALDO MICROSD", recovery_choices, 2);
            if (selected == kCancelled) {
                result = ESP_ERR_INVALID_STATE;
            } else if (selected == 0) {
                result = configure_recovery_key();
            }
        }
        if (result == ESP_OK) {
            result = save_stage(SetupStage::RecoveryDecisionMade);
        }
    }

    if (stage_ == SetupStage::RecoveryDecisionMade) {
        const char* layouts[]{"TECLADO US", "ESPANOL LATAM"};
        const std::size_t selected = choose("MAPA USB HID", layouts, 2);
        if (selected == kCancelled) return ESP_ERR_INVALID_STATE;
        result = save_layout(selected == 0
                                 ? vault::usb::KeyboardLayout::UnitedStates
                                 : vault::usb::KeyboardLayout::LatinAmericanSpanish);
        if (result == ESP_OK) result = save_stage(SetupStage::Complete);
    }
    authentication_.lock();
    if (result == ESP_OK) notice("CONFIG COMPLETA", "SE BLOQUEARA", "");
    return result;
}

esp_err_t ProductController::configure_recovery_key() {
    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    vault::backup::RecoveryKeyPresentation presentation{};
    std::array<std::uint8_t, vault::backup::kRecoveryChallengeCount>
        challenge_groups{};

    esp_err_t result = ESP_OK;
    if (edit_text("CLAVE MAESTRA", password.data(), password.size(), 1, true) !=
        EditResult::Accepted) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        result = authentication_.verify_master_password(
            password.data(), std::strlen(password.data()));
    }
    if (result == ESP_OK) {
        result = authentication_.copy_setup_vault_key(vault_key.data());
    }
    if (result == ESP_OK) {
        result = recovery_enrollment_.begin(
            reinterpret_cast<const std::uint8_t*>(password.data()),
            std::strlen(password.data()), vault::crypto::kProductPbkdf2Iterations,
            vault_key.data());
    }
    if (result == ESP_OK) {
        result = recovery_enrollment_.copy_presentation(presentation);
    }
    if (result == ESP_OK) {
        result = recovery_enrollment_.copy_challenge_group_numbers(
            challenge_groups);
    }

    for (std::size_t group = 0;
         result == ESP_OK && group < vault::backup::kRecoveryKeyGroupCount;
         group += 2) {
        char line1[22]{};
        char line2[22]{};
        std::snprintf(line1, sizeof(line1), "%02u %s",
                      static_cast<unsigned>(group + 1),
                      presentation.groups[group].data());
        if (group + 1 < vault::backup::kRecoveryKeyGroupCount) {
            std::snprintf(line2, sizeof(line2), "%02u %s",
                          static_cast<unsigned>(group + 2),
                          presentation.groups[group + 1].data());
        }
        notice("GUARDE RECOVERY KEY", line1, line2);
    }

    std::array<vault::backup::RecoveryGroupAnswer,
               vault::backup::kRecoveryChallengeCount>
        answers{};
    for (std::size_t index = 0;
         result == ESP_OK && index < answers.size(); ++index) {
        char title[22]{};
        std::array<char, vault::backup::kRecoveryKeyGroupSize + 1> entered{};
        std::snprintf(title, sizeof(title), "CONFIRME GRUPO %02u",
                      static_cast<unsigned>(challenge_groups[index]));
        if (edit_text(title, entered.data(), entered.size(),
                      vault::backup::kRecoveryKeyGroupSize, false) !=
            EditResult::Accepted) {
            result = ESP_ERR_INVALID_STATE;
        } else {
            answers[index].group_number = challenge_groups[index];
            std::copy_n(entered.begin(), vault::backup::kRecoveryKeyGroupSize,
                        answers[index].value.begin());
        }
        vault::crypto::CryptoService::secure_zero(entered.data(),
                                                   entered.size());
    }
    if (result == ESP_OK) {
        result = recovery_enrollment_.confirm(answers);
    } else {
        recovery_enrollment_.cancel();
    }

    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    vault::crypto::CryptoService::secure_zero(vault_key.data(),
                                               vault_key.size());
    vault::backup::RecoveryEnrollmentService::wipe_presentation(presentation);
    vault::crypto::CryptoService::secure_zero(answers.data(),
                                               sizeof(answers));
    if (result == ESP_OK) {
        notice("RECOVERY ACTIVA", "CLAVE CONFIRMADA", "RESPALDO HABILITADO");
    }
    return result;
}

esp_err_t ProductController::restore_from_recovery_media() {
    const vault::backup::SdSpiPinMap* const pins = recovery_sdspi_pin_map();
    if (pins == nullptr || authentication_.configured() ||
        stage_ != SetupStage::Empty) {
        return ESP_ERR_INVALID_STATE;
    }

    const char* diagnostic_stage = "SD INICIALIZAR";
    notice("INSERTE MICROSD", "RESPALDO RAW", "LUEGO CONTINUE");
    esp_err_t result = recovery_sd_.initialize(*pins);
    if (result == ESP_OK) {
        diagnostic_stage = "SD ESTRUCTURA";
        result = recovery_backup_store_.validate_media();
    }

    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    vault::backup::RecoveryKeyPresentation recovery_key{};
    if (result == ESP_OK) diagnostic_stage = "ENTRADA CLAVE";
    if (result == ESP_OK &&
        edit_text("CLAVE DEL RESPALDO", password.data(), password.size(), 1,
                  true) != EditResult::Accepted) {
        result = ESP_ERR_INVALID_STATE;
    }
    for (std::size_t group = 0;
         result == ESP_OK && group < vault::backup::kRecoveryKeyGroupCount;
         ++group) {
        diagnostic_stage = "ENTRADA GRUPOS";
        char title[22]{};
        std::snprintf(title, sizeof(title), "RECOVERY GRUPO %02u",
                      static_cast<unsigned>(group + 1));
        if (edit_text(title, recovery_key.groups[group].data(),
                      recovery_key.groups[group].size(),
                      vault::backup::kRecoveryKeyGroupSize, false) !=
            EditResult::Accepted) {
            result = ESP_ERR_INVALID_STATE;
        }
    }

    if (result == ESP_OK) diagnostic_stage = "RESERVAR RAM";
    auto* image = result == ESP_OK
                      ? allocate_sensitive_buffer(vault::backup::kRecoveryImageSize)
                      : nullptr;
    auto* comparison =
        result == ESP_OK
            ? allocate_sensitive_buffer(vault::backup::kRecoveryImageSize)
            : nullptr;
    auto* verification =
        result == ESP_OK
            ? allocate_sensitive_buffer(vault::storage::eeprom_map::kBlockSize)
            : nullptr;
    if (result == ESP_OK &&
        (image == nullptr || comparison == nullptr || verification == nullptr)) {
        result = ESP_ERR_NO_MEM;
    }

    vault::backup::RecoveryRestoreResult restore_result{};
    if (result == ESP_OK) {
        display_.render_lines("RESTAURANDO", "EEPROM RESPALDO",
                              "EEPROM PRINCIPAL", "NO DESCONECTE");
        result = recovery_restore_.restore_new_device(
            reinterpret_cast<const std::uint8_t*>(password.data()),
            std::strlen(password.data()), recovery_key, image,
            vault::backup::kRecoveryImageSize, comparison,
            vault::backup::kRecoveryImageSize, verification,
            vault::storage::eeprom_map::kBlockSize, restore_result);
        diagnostic_stage = restore_result.diagnostic_stage;
    }
    if (result == ESP_OK &&
        (!restore_result.restored || !restore_result.requires_new_biometrics)) {
        diagnostic_stage = "RESULTADO RESTAURAR";
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        diagnostic_stage = "MARCA HUELLA LOCAL";
        result = set_external_biometrics_ready(false);
    }
    if (result == ESP_OK) {
        diagnostic_stage = "GUARDAR ETAPA";
        result = save_stage(SetupStage::VaultFormatted);
    }

    recovery_sd_.shutdown();
    wipe_and_free(image, vault::backup::kRecoveryImageSize);
    wipe_and_free(comparison, vault::backup::kRecoveryImageSize);
    wipe_and_free(verification, vault::storage::eeprom_map::kBlockSize);
    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    vault::backup::RecoveryEnrollmentService::wipe_presentation(recovery_key);
    record_event(vault::audit::Event::BackupRestored, result);
    if (result == ESP_OK) {
        notice("DATOS RESTAURADOS", "HUELLAS NO COPIADAS",
               "ENROLE ESTE EQUIPO");
    } else {
#if CONFIG_VAULT_RECOVERY_DIAGNOSTICS
        notice("FALLO RESTAURAR", esp_err_to_name(result), diagnostic_stage);
        for (std::size_t slot = 0;
             slot < restore_result.backup_diagnostic.slots.size(); ++slot) {
            const auto& diagnostic = restore_result.backup_diagnostic.slots[slot];
            if (!diagnostic.attempted) continue;
            notice(slot == 0 ? "DIAG RANURA A" : "DIAG RANURA B",
                   diagnostic.stage, esp_err_to_name(diagnostic.result));
            if (diagnostic.wrapper_hash_attempted) {
                char crypto_status[22]{};
                const auto& crypto = diagnostic.wrapper.crypto;
                if (crypto.psa_status_available) {
                    std::snprintf(crypto_status, sizeof(crypto_status), "PSA %ld",
                                  static_cast<long>(crypto.psa_status));
                } else {
                    std::snprintf(crypto_status, sizeof(crypto_status), "PSA NO EJECUTADO");
                }
                char hash_status[22]{};
                if (diagnostic.wrapper_hash_result != ESP_OK) {
                    std::snprintf(hash_status, sizeof(hash_status), "HASH ERR %04X",
                                  static_cast<unsigned>(diagnostic.wrapper_hash_result));
                } else {
                    std::snprintf(hash_status, sizeof(hash_status), "%s",
                                  diagnostic.wrapper_hash_matches
                                      ? "HASH SOBRE COINCIDE" : "HASH SOBRE DIFERENTE");
                }
                notice(slot == 0 ? "DIAG SOBRE A" : "DIAG SOBRE B",
                       crypto_status, hash_status);
            }
        }
#else
        static_cast<void>(diagnostic_stage);
        notice("FALLO RESTAURAR", esp_err_to_name(result),
               "DATOS NO HABILITADOS");
#endif
    }
    return result;
}

esp_err_t ProductController::process_pending_recovery() {
    // La marca persistente de recuperacion no sustituye una autenticacion
    // actual tras el reinicio. No se reaplica SetPwd con auth bloqueada.
    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    const auto edit_result = edit_text("CLAVE RECUPERAR", password.data(),
                                        password.size(), 1, true);
    esp_err_t result = edit_result == EditResult::Accepted
                           ? authentication_.verify_master_password(
                                 password.data(), std::strlen(password.data()))
                           : ESP_ERR_INVALID_STATE;
    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    if (result != ESP_OK) {
        authentication_.lock();
        fingerprint_.invalidate_external_session();
        return result;
    }
    if (!fingerprint_.session_compatibility_enabled() &&
        fingerprint_.password_persistence_failed()) {
        led_.set(vault::led::Status::Error);
        const char* choices[]{"CANCELAR", "REINTENTAR"};
        const std::size_t selected = choose("FPM NO GUARDA CLAVE", choices, 2);
        if (selected == 0 || selected == kCancelled) {
            const esp_err_t cancel_result = set_recovery_pending(false);
            if (cancel_result == ESP_OK) {
                display_.render_lines("RECUPERACION",
                                      "CANCELADA",
                                      "HUELLA SIN CAMBIOS",
                                      "REINICIANDO");
                vTaskDelay(pdMS_TO_TICKS(1'000));
                esp_restart();
            }
            return cancel_result;
        }
    }

    led_.set(vault::led::Status::Authenticating);
    display_.render_lines("RECUPERACION",
                          "PREPARANDO FPM10A",
                          "VERIFICANDO CLAVE",
                          "ESPERE");
    // El borrado solo se ejecuta tras confirmar la recuperacion en
    // recovery_menu(); una credencial UART perdida no lo activa.
    result = prepare_fingerprint_session();
    if (result == ESP_OK) {
        result = set_external_biometrics_ready(false);
    }
    if (result == ESP_OK) {
        display_.render_lines("RECUPERACION",
                              "BORRANDO HUELLA",
                              "DEL FPM10A",
                              "ESPERE");
        result = fingerprint_.clear_database();
    }
    if (result == ESP_OK) result = biometric_store_.erase_all();
    if (result == ESP_OK) result = save_stage(SetupStage::SensorSecured);
    if (result == ESP_OK) result = set_recovery_pending(false);
    if (result == ESP_OK) {
        record_event(vault::audit::Event::BiometricReset);
        esp_restart();
    }
    return result;
}

/**
 * @details Combina clave maestra, dos comprobaciones biometricas y montaje del
 * repositorio. La Vault key se copia solo para mount() y se limpia enseguida.
 */
bool ProductController::authenticate() {
    if (authentication_.lockout_remaining_ms() != 0) {
        show_lockout_countdown();
        return false;
    }

    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    WipeOnExit password_guard{password.data(), password.size()};
    if (edit_text("CLAVE MAESTRA", password.data(), password.size(), 1, true) !=
        EditResult::Accepted) {
        return false;
    }
    led_.set(vault::led::Status::Authenticating);
    display_.render_lines("VERIFICANDO", "CLAVE MAESTRA", "", "");
    esp_err_t result = authentication_.verify_master_password(
        password.data(), std::strlen(password.data()));
    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    if (result != ESP_OK) {
        record_event(vault::audit::Event::AuthenticationFailure, result, vault::audit::Detail::MasterPassword);
        if (authentication_.credential_rejected()) {
            notice("ACCESO DENEGADO", "CLAVE INVALIDA");
        } else {
            notice("NO SE PUDO VERIFICAR", "INTENTE NUEVAMENTE");
        }
        return false;
    }
    record_event(vault::audit::Event::PasswordAccepted);

    result = prepare_fingerprint_session();
    if (result != ESP_OK) {
        authentication_.lock();
        fingerprint_.invalidate_external_session();
        notice("FPM NO PREPARADO",
               esp_err_to_name(result),
               "HUELLAS CONSERVADAS");
        return false;
    }

    result = authenticate_fingerprint();
    if (result != ESP_OK) {
        record_event(vault::audit::Event::AuthenticationFailure, result, vault::audit::Detail::Fingerprint);
        authentication_.lock();
        fingerprint_.invalidate_external_session();
        if (biometric_authentication_.cancelled()) {
            notice("AUTENTICACION", "CANCELADA");
        } else if (biometric_authentication_.rejected()) {
            notice("ACCESO DENEGADO", "HUELLA INVALIDA", esp_err_to_name(result));
        } else if (result == ESP_ERR_TIMEOUT) {
            notice("TIEMPO AGOTADO", "INTENTE NUEVAMENTE");
        } else {
            notice("NO SE PUDO VERIFICAR", "INTENTE NUEVAMENTE");
        }
        return false;
    }

    vault::crypto::CryptoService::secure_zero(password.data(), password.size());

    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key{};
    result = authentication_.copy_vault_key(vault_key.data());
    std::uint8_t repaired = 0;
    if (result == ESP_OK) {
        result = repository_.mount(vault_key.data());
        repaired = repository_.last_mount_repairs();
    }
    if (result == ESP_OK) load_backup_reminder(vault_key.data());
    vault::crypto::CryptoService::secure_zero(vault_key.data(), vault_key.size());
    if (repaired != 0) {
        record_event(vault::audit::Event::MirrorRepaired, ESP_OK,
                     static_cast<vault::audit::Detail>(repaired));
    }
    if (result != ESP_OK) {
        record_event(vault::audit::Event::VaultMountFailed, result);
        authentication_.lock();
        notice("BOVEDA INVALIDA", esp_err_to_name(result));
        return false;
    }
    const auto health = repository_.health();
    if ((!health.primary_present || !health.backup_present || !health.synchronized) &&
        confirm("MODO DEGRADADO?")) {
        static_cast<void>(repository_.confirm_degraded_writes());
    }
    session_active_ = true;
    mark_activity();
    led_.set(vault::led::Status::SessionActive);
    record_event(vault::audit::Event::SessionOpened);
    return true;
}

esp_err_t ProductController::prepare_fingerprint_session() {
    display_.render_lines("PREPARANDO FPM10A",
                          fingerprint_.session_compatibility_enabled()
                              ? "SESION UART" : "VERIFICANDO CLAVE",
                          "HUELLAS CONSERVADAS", "ESPERE");
    const esp_err_t result = fingerprint_.prepare_external_session(authentication_);
    record_event(vault::audit::Event::SensorPrepared, result);
    if (result == ESP_ERR_NOT_FINISHED &&
        !fingerprint_.session_compatibility_enabled() &&
        fingerprint_.password_activation_pending()) {
        display_.render_lines("CLAVE FPM PENDIENTE", "DESCONECTE EQUIPO",
                              "ESPERE 30 SEGUNDOS", "Y VUELVA A CONECTAR");
        while (true) vTaskDelay(portMAX_DELAY);
    }
    return result;
}

esp_err_t ProductController::authenticate_fingerprint() {
    if (!external_biometrics_ready_) {
        return ESP_ERR_INVALID_STATE;
    }
    authentication_capture_started_ = false;
    authentication_cancel_available_ = false;
    authentication_cancelled_ = false;
    // No aceptar pulsaciones residuales del editor o de la preparacion como cancelacion.
    vault::domain::Event stale{};
    while (events_.receive(stale, 0)) {}
    vault::biometric::ExternalAuthenticationResult authentication_result{};
    const esp_err_t result = biometric_authentication_.authenticate(
        authentication_result,
        external_authentication_progress,
        this);
    if (result == ESP_OK && !authentication_result.unlocked) {
        return ESP_ERR_INVALID_STATE;
    }
    return result;
}

esp_err_t ProductController::biometric_role_exists(
    const vault::biometric::TemplateRole role,
    bool& exists) {
    exists = false;
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> biometric_key{};
    esp_err_t result = authentication_.derive_biometric_key(
        biometric_key.data());
    vault::biometric::RoleScanResult scan{};
    if (result == ESP_OK) {
        result = biometric_store_.scan(role, biometric_key.data(), scan);
        if (result == ESP_ERR_NOT_FOUND) {
            result = ESP_OK;
        } else if (result == ESP_OK) {
            exists = scan.has_active;
        }
    }
    vault::crypto::CryptoService::secure_zero(biometric_key.data(),
                                               biometric_key.size());
    return result;
}

bool ProductController::external_enrollment_progress(
    void* const context,
    const vault::biometric::EnrollmentStage stage) {
    auto* controller = static_cast<ProductController*>(context);
    if (controller == nullptr) return false;

    vault::ui::UiFrame frame{};
    frame.left_icon = vault::ui::IconKind::Fingerprint;
    frame.footer_mode = vault::ui::FooterMode::Text;
    frame.footer_text = "2X-CANCELAR";
    frame.header = controller->stage_ == SetupStage::SensorSecured
                       ? "HUELLA PRINCIPAL"
                       : "HUELLA RESPALDO";
    frame.animation_phase = 4;
    switch (stage) {
        case vault::biometric::EnrollmentStage::ReadingSensorProfile:
            frame.line1 = "LEYENDO PERFIL";
            frame.line2 = "DEL FPM10A";
            break;
        case vault::biometric::EnrollmentStage::WaitingFirstSample:
            frame.line1 = "PONGA EL DEDO";
            frame.line2 = "MUESTRA 1 DE 2";
            frame.animation_phase = 1;
            break;
        case vault::biometric::EnrollmentStage::WaitingRemoval:
        case vault::biometric::EnrollmentStage::WaitingPositiveRemoval:
        case vault::biometric::EnrollmentStage::WaitingNegativeRemoval:
            frame.line1 = "RETIRE EL DEDO";
            frame.line2 = "ESPERE";
            frame.animation_phase = 3;
            break;
        case vault::biometric::EnrollmentStage::WaitingSecondSample:
            frame.line1 = "PONGA EL DEDO";
            frame.line2 = "MUESTRA 2 DE 2";
            frame.animation_phase = 2;
            break;
        case vault::biometric::EnrollmentStage::CreatingModel:
            frame.line1 = "CREANDO MODELO";
            frame.line2 = "ESPERE";
            break;
        case vault::biometric::EnrollmentStage::ExportingModel:
            frame.line1 = "EXPORTANDO MODELO";
            frame.line2 = "1536 BYTES";
            break;
        case vault::biometric::EnrollmentStage::CheckingOtherRole:
            frame.line1 = "COMPROBANDO DEDO";
            frame.line2 = "DISTINTO";
            break;
        case vault::biometric::EnrollmentStage::PreparingStorage:
            frame.line1 = "PREPARANDO SLOT";
            frame.line2 = "A/B EXTERNO";
            break;
        case vault::biometric::EnrollmentStage::VerifyingPreparedStorage:
            frame.line1 = "VERIFICANDO SLOT";
            frame.line2 = "PREPARADO";
            break;
        case vault::biometric::EnrollmentStage::WaitingPositiveSample:
            frame.line1 = "PONGA MISMO DEDO";
            frame.line2 = "CONTROL POSITIVO";
            frame.animation_phase = 1;
            break;
        case vault::biometric::EnrollmentStage::VerifyingPositiveSample:
            frame.line1 = "VALIDANDO MISMO";
            frame.line2 = "DEBE COINCIDIR";
            break;
        case vault::biometric::EnrollmentStage::WaitingNegativeSample:
            frame.line1 = "PONGA OTRO DEDO";
            frame.line2 = "CONTROL NEGATIVO";
            frame.animation_phase = 2;
            break;
        case vault::biometric::EnrollmentStage::VerifyingNegativeSample:
            frame.line1 = "VALIDANDO OTRO";
            frame.line2 = "NO DEBE COINCIDIR";
            break;
        case vault::biometric::EnrollmentStage::CommittingStorage:
            frame.line1 = "CONFIRMANDO SLOT";
            frame.line2 = "NO DESCONECTE";
            frame.footer_text = "ESPERE";
            break;
        case vault::biometric::EnrollmentStage::Complete:
            frame.line1 = "PERFIL GUARDADO";
            frame.line2 = "BIO_TPL A/B";
            frame.footer_text = "ESPERE";
            frame.animation_phase = 0;
            break;
    }
    controller->display_.render_frame(frame);

    vault::domain::Event event{};
    while (controller->events_.receive(event, 0)) {
        controller->mark_activity();
        if (event == vault::domain::Event::DoubleSelect ||
            event == vault::domain::Event::Logout ||
            event == vault::domain::Event::InactivityTimeout) {
            return false;
        }
    }
    return true;
}

bool ProductController::external_authentication_progress(
    void* const context,
    const vault::biometric::AuthenticationStage stage,
    const vault::biometric::TemplateRole role) {
    auto* controller = static_cast<ProductController*>(context);
    if (controller == nullptr) return false;

    controller->service_authentication_maintenance();
    if (stage == vault::biometric::AuthenticationStage::FirstFingerDetected) {
        controller->authentication_capture_started_ = true;
        controller->authentication_cancel_available_ = false;
    } else if (stage == vault::biometric::AuthenticationStage::WaitingFirstSample) {
        controller->authentication_cancel_available_ = !controller->authentication_capture_started_;
    }
    const bool polling = stage == vault::biometric::AuthenticationStage::FirstCapturePolling;
    vault::ui::UiFrame frame{};
    frame.left_icon = vault::ui::IconKind::Fingerprint;
    frame.footer_mode = vault::ui::FooterMode::Text;
    frame.footer_text = role == vault::biometric::TemplateRole::Primary
                            ? "PERFIL PRINCIPAL"
                            : "PERFIL RESPALDO";
    frame.header = "SEGUNDO FACTOR";
    frame.animation_phase = 4;
    switch (stage) {
        case vault::biometric::AuthenticationStage::FirstCapturePolling:
            break;
        case vault::biometric::AuthenticationStage::FirstFingerDetected:
            frame.line1 = "DEDO DETECTADO";
            frame.line2 = "CAPTURANDO";
            break;
        case vault::biometric::AuthenticationStage::ReferenceLoaded:
            frame.line1 = "REFERENCIA LISTA";
            frame.line2 = "BUFFER 2";
            break;
        case vault::biometric::AuthenticationStage::WaitingFirstSample:
            frame.line1 = "PONGA EL DEDO";
            frame.line2 = "MUESTRA 1 DE 2";
            frame.animation_phase = 1;
            break;
        case vault::biometric::AuthenticationStage::VerifyingFirstSample:
            frame.line1 = "COMPARANDO";
            frame.line2 = "MUESTRA 1";
            break;
        case vault::biometric::AuthenticationStage::WaitingRemoval:
            frame.line1 = "RETIRE EL DEDO";
            frame.line2 = "Y REPITA";
            frame.animation_phase = 3;
            break;
        case vault::biometric::AuthenticationStage::WaitingSecondSample:
            frame.line1 = "PONGA EL DEDO";
            frame.line2 = "MUESTRA 2 DE 2";
            frame.animation_phase = 2;
            break;
        case vault::biometric::AuthenticationStage::VerifyingSecondSample:
            frame.line1 = "COMPARANDO";
            frame.line2 = "MUESTRA 2";
            break;
        case vault::biometric::AuthenticationStage::SwitchingToBackup:
            frame.line1 = "PROBANDO PERFIL";
            frame.line2 = "DE RESPALDO";
            break;
        case vault::biometric::AuthenticationStage::Complete:
            frame.header = "HUELLA ACEPTADA";
            frame.line1 = "DOS MUESTRAS";
            frame.line2 = "COINCIDEN";
            frame.animation_phase = 0;
            break;
    }
    if (controller->authentication_cancel_available_) frame.footer_text = "2X-CANCELAR";
    if (!polling) controller->display_.render_frame(frame);

    vault::domain::Event event{};
    while (controller->events_.receive(event, 0)) {
        controller->mark_activity();
        if (controller->authentication_cancel_available_ &&
            event == vault::domain::Event::DoubleSelect) {
            controller->authentication_cancelled_ = true;
            return false;
        }
    }
    return true;
}

void ProductController::session_loop() {
    offer_backup_reminder();  // Once per unlocked session, not on every menu redraw.
    const char* menu[]{"CUENTAS", "ANADIR", "RESPALDAR",
                       "DIAGNOSTICO", "CERRAR SESION"};
    while (session_active_) {
        const std::size_t selected = choose("MENU PRINCIPAL", menu, 5);
        if (selected == kCancelled || selected == 4) break;
        switch (selected) {
            case 0: accounts_menu(); break;
            case 1: add_account(); break;
            case 2: recovery_sd_backup_menu(); break;
            case 3: diagnostics_menu(); break;
            default: break;
        }
    }
    lock_session();
}

/**
 * @details Desactiva la sesion, desmonta el repositorio, bloquea autenticacion,
 * limpia el display, actualiza el LED y registra el cierre cuando correspondia.
 */
void ProductController::lock_session() {
    const bool was_active = session_active_;
    session_active_ = false;
    repository_.unmount();
    authentication_.lock();
    fingerprint_.invalidate_external_session();
    display_.clear_sensitive();
    led_.set(vault::led::Status::Locked);
    if (was_active) {
        record_event(vault::audit::Event::SessionLocked);
    }
}

ProductController::EditResult ProductController::edit_text(
    const char* title,
    char* output,
    const std::size_t capacity,
    const std::size_t minimum_length,
    const bool masked,
    const bool digits_only) {
    if (title == nullptr || output == nullptr || capacity == 0 ||
        capacity > kEditorMaximumCapacity || minimum_length >= capacity) {
        return EditResult::Error;
    }
    std::size_t length = strnlen(output, capacity);
    if (length >= capacity) return EditResult::Error;

    std::array<char, kEditorMaximumCapacity> original{};
    copy_text(original.data(), capacity, output);
    vault::editor::TextEditorState editor(digits_only);
    bool validation_error = false;

    auto restore_original = [&]() {
        vault::crypto::CryptoService::secure_zero(output, capacity);
        copy_text(output, capacity, original.data());
    };
    auto clear_original = [&]() {
        vault::crypto::CryptoService::secure_zero(original.data(), original.size());
    };

    while (true) {
        char preview[kEditorPreview + 1]{};
        const std::size_t shown = std::min(length, kEditorPreview);
        const std::size_t source_start = length - shown;
        for (std::size_t index = 0; index < shown; ++index) {
            preview[index] = masked ? '*' : output[source_start + index];
        }
        char selection[22]{};
        if (editor.view() == vault::editor::View::CharacterSelection) {
            format_character_carousel(editor, selection, sizeof(selection));
        } else {
            format_action_carousel(editor, selection, sizeof(selection));
        }
        char validation[22]{};
        if (validation_error) {
            std::snprintf(validation,
                          sizeof(validation),
                          "MINIMO %u",
                          static_cast<unsigned>(minimum_length));
        }
        vault::ui::UiFrame frame{};
        frame.header = editor.view() == vault::editor::View::ActionMenu
                           ? "ACCIONES"
                           : title;
        frame.line1 = editor.view() == vault::editor::View::ActionMenu ? "" : preview;
        frame.line2 = selection;
        frame.footer_text = validation_error
                                ? validation
                                : (editor.view() == vault::editor::View::ActionMenu
                                       ? "1X-OK 2X-VOLVER"
                                       : "1X-OK 2X-MENU H-DEL");
        frame.body_alignment = editor.view() == vault::editor::View::ActionMenu
                                   ? vault::ui::TextAlign::Center
                                   : vault::ui::TextAlign::Left;
        display_.render_frame(frame);

        vault::domain::Event event{};
        if (!next_event(event, session_active_)) {
            restore_original();
            clear_original();
            return EditResult::Cancelled;
        }
        validation_error = false;
        if (event == vault::domain::Event::RotateClockwise) {
            editor.rotate_clockwise();
        } else if (event == vault::domain::Event::RotateCounterClockwise) {
            editor.rotate_counterclockwise();
        } else if (event == vault::domain::Event::DoubleSelect) {
            if (editor.view() == vault::editor::View::CharacterSelection) {
                editor.open_action_menu();
            } else {
                editor.close_action_menu();
            }
        } else if (event == vault::domain::Event::LongSelect) {
            if (editor.view() == vault::editor::View::CharacterSelection &&
                length != 0) {
                output[--length] = '\0';
            }
        } else if (event == vault::domain::Event::Select) {
            if (editor.view() == vault::editor::View::CharacterSelection) {
                if (length + 1 < capacity) {
                    output[length++] = editor.selected_character();
                    output[length] = '\0';
                }
                continue;
            }

            const vault::editor::Action action = editor.selected_action();
            if (action == vault::editor::Action::Alphabetic ||
                action == vault::editor::Action::Digits ||
                action == vault::editor::Action::Symbols) {
                editor.apply_mode_action(action);
            } else if (action == vault::editor::Action::Finish) {
                if (length >= minimum_length) {
                    clear_original();
                    return EditResult::Accepted;
                }
                validation_error = true;
            } else if (action == vault::editor::Action::Cancel) {
                restore_original();
                clear_original();
                return EditResult::Cancelled;
            }
        }
    }
}

std::size_t ProductController::choose(const char* title,
                                      const char* const* choices,
                                      const std::size_t count,
                                      const std::size_t initial) {
    if (choices == nullptr || count == 0) return kCancelled;
    std::size_t selected = initial < count ? initial : 0;
    while (true) {
        char counter[32]{};
        std::snprintf(counter,
                      sizeof(counter),
                      "%u DE %u",
                      static_cast<unsigned>(selected + 1),
                      static_cast<unsigned>(count));
        vault::ui::UiFrame frame{};
        frame.header = title;
        frame.line1 = choices[selected];
        frame.line2 = count > 1 ? choices[(selected + 1) % count] : "";
        frame.footer_text = counter;
        frame.selected_line = 0;
        frame.body_alignment = vault::ui::TextAlign::Left;
        display_.render_frame(frame);
        vault::domain::Event event{};
        if (!next_event(event, session_active_)) return kCancelled;
        if (event == vault::domain::Event::RotateClockwise) {
            selected = (selected + 1) % count;
        } else if (event == vault::domain::Event::RotateCounterClockwise) {
            selected = (selected + count - 1) % count;
        } else if (event == vault::domain::Event::Select ||
                   event == vault::domain::Event::DoubleSelect ||
                   event == vault::domain::Event::LongSelect) {
            return selected;
        }
    }
}

bool ProductController::confirm(const char* question) {
    const char* choices[]{"NO", "SI"};
    return choose(question, choices, 2) == 1;
}

void ProductController::notice(const char* line0,
                               const char* line1,
                               const char* line2,
                               const char* line3) {
    display_.render_lines(line0, line1, line2, line3);
    while (true) {
        vault::domain::Event event{};
        if (!next_event(event, session_active_)) return;
        if (event == vault::domain::Event::Select ||
            event == vault::domain::Event::DoubleSelect ||
            event == vault::domain::Event::LongSelect) return;
    }
}

bool ProductController::next_event(vault::domain::Event& event,
                                   const bool session_timed) {
    while (true) {
        service_authentication_maintenance();
        if (session_timed &&
            (xTaskGetTickCount() - last_activity_) >=
                pdMS_TO_TICKS(kSessionTimeoutMs)) {
            session_active_ = false;
            return false;
        }
        if (!events_.receive(event, pdMS_TO_TICKS(100))) continue;
        if (event == vault::domain::Event::Logout ||
            event == vault::domain::Event::InactivityTimeout) {
            session_active_ = false;
            return false;
        }
        mark_activity();
        return true;
    }
}

void ProductController::service_authentication_maintenance() {
    authentication_.service_pending_writes();
    const auto persistence = authentication_.persistence_result();
    if (persistence != last_auth_persistence_result_) {
        if (persistence != ESP_OK) record_event(vault::audit::Event::HardwareFailure, persistence);
        last_auth_persistence_result_ = persistence;
    }
    const auto timer = authentication_.timer_result();
    if (timer != last_auth_timer_result_) {
        if (timer != ESP_OK) record_event(vault::audit::Event::HardwareFailure, timer);
        last_auth_timer_result_ = timer;
    }
}

void ProductController::show_lockout_countdown() {
    led_.set(vault::led::Status::Locked);
    std::uint32_t previous = UINT32_MAX;
    while (true) {
        service_authentication_maintenance();
        const auto remaining = authentication_.lockout_remaining_ms();
        const auto seconds = (remaining + 999U) / 1000U;
        if (seconds != previous) {
            previous = seconds;
            char text[22]{};
            std::snprintf(text, sizeof(text), "REINTENTE EN %02lu:%02lu",
                static_cast<unsigned long>(seconds / 60U),
                static_cast<unsigned long>(seconds % 60U));
            display_.render_lines("BLOQUEO TEMPORAL", seconds != 0 ? text : "YA PUEDE REINTENTAR",
                                  "ACCESO BLOQUEADO", seconds != 0 ? "2X-VOLVER" : "PULSE PARA SEGUIR");
        }
        vault::domain::Event event{};
        if (!events_.receive(event, pdMS_TO_TICKS(100))) continue;
        if (event == vault::domain::Event::DoubleSelect ||
            event == vault::domain::Event::Logout ||
            event == vault::domain::Event::InactivityTimeout) return;
        if (seconds == 0 && event == vault::domain::Event::Select) return;
    }
}

void ProductController::mark_activity() {
    last_activity_ = xTaskGetTickCount();
    led_.set_session_activity(last_activity_, pdMS_TO_TICKS(kSessionTimeoutMs));
}

void ProductController::accounts_menu() {
    if (!session_active_) return;
    if (repository_.count() == 0) {
        notice("CUENTAS", "BOVEDA VACIA");
        return;
    }
    std::array<std::array<char, 22>, vault::repository::AccountRepository::kMaxAccounts>
        labels{};
    std::array<const char*, vault::repository::AccountRepository::kMaxAccounts>
        choices{};
    std::array<std::size_t, vault::repository::AccountRepository::kMaxAccounts>
        indexes{};
    std::size_t count = 0;
    vault::repository::Account account{};
    for (std::size_t index = 0;
         index < vault::repository::AccountRepository::kMaxAccounts;
         ++index) {
        if (!repository_.occupied(index) || repository_.read(index, account) != ESP_OK) {
            continue;
        }
        copy_text(labels[count].data(), labels[count].size(), account.name.data());
        choices[count] = labels[count].data();
        indexes[count] = index;
        count++;
    }
    vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
    const std::size_t selected = choose("SELECCIONE CUENTA", choices.data(), count);
    if (selected == kCancelled || selected >= count ||
        repository_.read(indexes[selected], account) != ESP_OK) {
        vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
        return;
    }

    std::size_t last_action = 0;
    while (session_active_) {
        const char* actions[]{"USUARIO", "CONTRASENA", "ESCRIBIR HID",
                              "ESCRIBIR USUARIO", "ESCRIBIR CONTRASENA",
                              "EDITAR", "BORRAR", "VOLVER"};
        const std::size_t action = choose(account.name.data(), actions, 8, last_action);
        if (!session_active_ || action == kCancelled || action >= 7) break;
        last_action = action;
        if (action == 0) {
            show_account_value(account.username.data(), false);
            continue;
        }
        if (action == 1) {
            if (confirm("MOSTRAR CLAVE?")) reveal_temporarily(account.password.data());
            continue;
        }
        if (action == 2 && confirm("ESCRIBIR AHORA?")) {
            const esp_err_t result = usb_.type_credentials(account.username.data(),
                                                           account.password.data(),
                                                           session_active_, true);
            record_event(vault::audit::Event::HidTyped, result, vault::audit::Detail::HidCombined);
            notice(result == ESP_OK ? "HID COMPLETADO" : "FALLO HID", esp_err_to_name(result));
        } else if (action == 3) {
            write_account_field(account, true);
        } else if (action == 4) {
            write_account_field(account, false);
        } else if (action == 5) {
            edit_account(indexes[selected], account);
            continue;
        } else if (action == 6 && confirm("BORRAR CUENTA?")) {
            const esp_err_t result = repository_.erase(indexes[selected]);
            record_event(vault::audit::Event::AccountDeleted, result);
            notice(result == ESP_OK ? "CUENTA BORRADA" : "FALLO AL BORRAR", esp_err_to_name(result));
        }
        // Las acciones HID y borrado conservan su retorno anterior al menu principal.
        break;
    }
    vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
}

std::uint16_t ProductController::account_edit_mask(
    const vault::repository::Account& before,
    const vault::repository::Account& after) {
    // Compare text, not unused bytes after NUL or timestamps.
    return (std::strcmp(before.name.data(), after.name.data()) ? 1U : 0U) |
           (std::strcmp(before.username.data(), after.username.data()) ? 2U : 0U) |
           (std::strcmp(before.password.data(), after.password.data()) ? 4U : 0U) |
           (std::strcmp(before.url.data(), after.url.data()) ? 8U : 0U) |
           (std::strcmp(before.note.data(), after.note.data()) ? 16U : 0U);
}

bool ProductController::choose_edit_password_length(std::size_t& length) {
    length = 20;
    while (session_active_) {
        char value[22]{};
        std::snprintf(value, sizeof(value), "%u CARACTERES", static_cast<unsigned>(length));
        display_.render_lines("LONGITUD", value, "RANGO 16 A 63", "PULSE OK 2X CANCELA");
        vault::domain::Event event{};
        if (!next_event(event, true)) return false;
        if (event == vault::domain::Event::DoubleSelect ||
            event == vault::domain::Event::LongSelect) return false;
        if (event == vault::domain::Event::Select) return true;
        if (event == vault::domain::Event::RotateClockwise && length < 63) ++length;
        if (event == vault::domain::Event::RotateCounterClockwise && length > 16) --length;
    }
    return false;
}

esp_err_t ProductController::write_edited_account(
    const std::size_t slot, const vault::repository::Account& draft) {
    if (!session_active_ || slot >= vault::repository::AccountRepository::kMaxAccounts)
        return ESP_ERR_INVALID_STATE;
    esp_err_t result = ESP_FAIL;
    if (!edit_write_uncertain_) {
        if (!repository_.mounted() || !repository_.occupied(slot)) return ESP_ERR_INVALID_STATE;
        result = backup_reminder_.begin_edit(repository_.generation(), slot);
        backup_reminder_result_ = result;
        if (result == ESP_OK) {
            result = repository_.write(slot, draft);
            if (result == ESP_OK) {
                backup_reminder_result_ = backup_reminder_.finish_edit(
                    repository_.generation(), repository_.occupied_mask());
            }
        }
        if (result == ESP_OK && backup_reminder_result_ == ESP_OK) {
            led_.set_backup_pending(backup_reminder_.pending());
            return ESP_OK;
        }
        edit_write_uncertain_ = true;
    }

    // A failure may already have published an EEPROM index or the NVS commit.
    // Resolve that intent before permitting a second write or reporting success.
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> key{};
    esp_err_t recovery = authentication_.copy_vault_key(key.data());
    if (recovery == ESP_OK) recovery = repository_.mount(key.data());
    if (recovery == ESP_OK) {
        load_backup_reminder(key.data());
        recovery = backup_reminder_result_;
    }
    vault::crypto::CryptoService::secure_zero(key.data(), key.size());
    vault::repository::Account published{};
    if (recovery == ESP_OK) recovery = repository_.read(slot, published);
    if (recovery == ESP_OK) {
        edit_write_uncertain_ = false;
        if (account_edit_mask(published, draft) == 0 &&
            published.created_at == draft.created_at && published.updated_at == draft.updated_at)
            result = ESP_OK;
        else if (result == ESP_OK) result = ESP_FAIL;
    } else {
        result = recovery;
    }
    vault::crypto::CryptoService::secure_zero(&published, sizeof(published));
    led_.set_backup_pending(backup_reminder_.pending() || recovery != ESP_OK);
    return result;
}

void ProductController::edit_account(
    const std::size_t slot, vault::repository::Account& current) {
    if (!session_active_) return;
    vault::repository::Account draft = current;
    edit_write_uncertain_ = false;
    std::size_t selected = 0;
    while (session_active_) {
        const char* fields[]{"NOMBRE", "USUARIO", "CONTRASENA", "URL", "NOTA",
                              "GUARDAR CAMBIOS", "DESCARTAR CAMBIOS"};
        const std::size_t field = choose("EDITAR", fields, 7, selected);
        if (!session_active_ || field == kCancelled || field >= 6) break;
        selected = field;
        // While a write is unresolved, preserve the exact draft for recovery.
        if (edit_write_uncertain_ && field != 5) {
            notice("GUARDADO PENDIENTE", "REINTENTE GUARDAR");
            continue;
        }
        if (field == 0) {
            static_cast<void>(edit_text("NOMBRE", draft.name.data(), draft.name.size(), 1, false));
        } else if (field == 1) {
            static_cast<void>(edit_text("USUARIO", draft.username.data(), draft.username.size(), 1, false));
        } else if (field == 2) {
            const char* modes[]{"INTRODUCIR", "GENERAR", "VOLVER"};
            const auto mode = choose("CONTRASENA", modes, 3);
            if (!session_active_) break;
            if (mode == 0) {
                static_cast<void>(edit_text("CONTRASENA", draft.password.data(), draft.password.size(), 1, true));
            } else if (mode == 1) {
                std::size_t length{};
                if (choose_edit_password_length(length) && session_active_) {
                    std::array<char, 64> generated{};
                    const esp_err_t result = password_generator_.generate(length, generated.data(), generated.size());
                    if (result == ESP_OK) draft.password = generated;
                    else notice("FALLO AL GENERAR", esp_err_to_name(result));
                    vault::crypto::CryptoService::secure_zero(generated.data(), generated.size());
                }
            }
        } else if (field == 3) {
            static_cast<void>(edit_text("URL OPCIONAL", draft.url.data(), draft.url.size(), 0, false));
        } else if (field == 4) {
            static_cast<void>(edit_text("NOTA OPCIONAL", draft.note.data(), draft.note.size(), 0, false));
        } else if (field == 5) {
            const auto mask = account_edit_mask(current, draft);
            if (mask == 0) {
                notice("SIN CAMBIOS");
                break;
            }
            if (!confirm("GUARDAR CAMBIOS?") || !session_active_) continue;
            if (!edit_write_uncertain_) draft.updated_at = static_cast<std::uint64_t>(esp_timer_get_time());
            const esp_err_t result = write_edited_account(slot, draft);
            record_event(vault::audit::Event::AccountEdited, result,
                static_cast<vault::audit::Detail>(static_cast<std::uint16_t>(vault::audit::Detail::AccountEditFields) | mask));
            if (result == ESP_OK) current = draft;
            notice(result == ESP_OK ? "CUENTA ACTUALIZADA" : "FALLO AL GUARDAR", esp_err_to_name(result));
            if (result == ESP_OK) {
                offer_backup_reminder();
                break;
            }
            // Keep the draft and the selected save option for another attempt.
        }
    }
    vault::crypto::CryptoService::secure_zero(&draft, sizeof(draft));
    display_.clear_sensitive();
    // No further mutation may use a stale index after an unresolved write.
    if (edit_write_uncertain_) lock_session();
}

void ProductController::write_account_field(
    const vault::repository::Account& account,
    const bool username_first) {
    if (!session_active_ ||
        !confirm(username_first ? "ESCRIBIR USUARIO?" : "ESCRIBIR CONTRASENA?")) {
        return;
    }
    bool writing_username = username_first;
    while (session_active_) {
        const esp_err_t result = usb_.type_secret(
            writing_username ? account.username.data() : account.password.data(),
            session_active_, true);
        record_event(vault::audit::Event::HidTyped, result,
                     writing_username ? vault::audit::Detail::HidUsername : vault::audit::Detail::HidPassword);
        if (result != ESP_OK) {
            notice("FALLO HID", esp_err_to_name(result));
            return;
        }
        if (!writing_username) {
            notice("HID COMPLETADO", esp_err_to_name(result));
            return;
        }
        // La cuenta permanece en el llamador. Mostrar esta opcion no envia
        // nada: elegirla constituye la segunda confirmacion local explicita.
        const char* next[]{"ESCRIBIR CONTRASENA", "VOLVER"};
        if (choose("USUARIO ENVIADO", next, 2) != 0) {
            return;
        }
        writing_username = false;
    }
}

void ProductController::add_account() {
    if (repository_.count() >= vault::repository::AccountRepository::kMaxAccounts) {
        notice("LIMITE ALCANZADO", "MAXIMO 31 CUENTAS");
        return;
    }
    const char* types[]{"CUENTA NORMAL", "CUENTA RAPIDA", "VOLVER"};
    const std::size_t type = choose("TIPO DE CUENTA", types, 3);
    if (!session_active_) return;
    if (type == 0) {
        add_normal_account();
    } else if (type == 1) {
        add_quick_account();
    }
}

void ProductController::add_normal_account() {
    if (!session_active_) return;
    creation_uncertain_ = false;
    backup_reminder_result_ = ESP_OK;
    if (repository_.count() >= vault::repository::AccountRepository::kMaxAccounts) {
        notice("LIMITE ALCANZADO", "MAXIMO 31 CUENTAS");
        return;
    }
    std::size_t slot = 0;
    while (slot < vault::repository::AccountRepository::kMaxAccounts &&
           repository_.occupied(slot)) slot++;
    vault::repository::Account account{};
    if (edit_text("NOMBRE", account.name.data(), account.name.size(), 1, false) !=
            EditResult::Accepted ||
        edit_text("USUARIO", account.username.data(), account.username.size(), 1, false) !=
            EditResult::Accepted) {
        return;
    }
    const char* password_modes[]{"GENERAR", "INTRODUCIR"};
    const std::size_t mode = choose("CONTRASENA", password_modes, 2);
    esp_err_t result = ESP_OK;
    if (mode == 0) {
        result = password_generator_.generate(choose_password_length(),
                                              account.password.data(),
                                              account.password.size());
    } else if (mode == 1) {
        result = edit_text("CONTRASENA",
                           account.password.data(),
                           account.password.size(),
                           1,
                           true) == EditResult::Accepted
                     ? ESP_OK
                     : ESP_ERR_INVALID_STATE;
    } else {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        static_cast<void>(edit_text("URL OPCIONAL",
                                    account.url.data(),
                                    account.url.size(),
                                    0,
                                    false));
        static_cast<void>(edit_text("NOTA OPCIONAL",
                                    account.note.data(),
                                    account.note.size(),
                                    0,
                                    false));
        account.created_at = static_cast<std::uint64_t>(esp_timer_get_time());
        account.updated_at = account.created_at;
        result = write_new_account(slot, account);
    }
    record_event(vault::audit::Event::AccountWritten, result, vault::audit::Detail::AccountNormal);
    notice(result == ESP_OK ? "CUENTA GUARDADA" : "FALLO AL GUARDAR",
           esp_err_to_name(result));
    vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
    account_creation_finished(result);
}

esp_err_t ProductController::make_quick_account_name(
    const quick_account::Date& date, char* output, const std::size_t capacity) {
    if (output == nullptr || capacity < 19) return ESP_ERR_INVALID_ARG;
    constexpr std::size_t maximum = vault::repository::AccountRepository::kMaxAccounts;
    std::array<bool, maximum> used{};
    vault::repository::Account existing{};
    std::array<char, 48> candidate{};
    for (std::size_t slot = 0; slot < maximum; ++slot) {
        if (!repository_.occupied(slot)) continue;
        const esp_err_t result = repository_.read(slot, existing);
        if (result != ESP_OK) {
            vault::crypto::CryptoService::secure_zero(&existing, sizeof(existing));
            return result;
        }
        for (std::size_t number = 1; number <= maximum; ++number) {
            std::snprintf(candidate.data(), candidate.size(),
                          "RAPIDA %02u/%02u/%02u-%02u",
                          static_cast<unsigned>(date.day),
                          static_cast<unsigned>(date.month),
                          static_cast<unsigned>(date.year),
                          static_cast<unsigned>(number));
            if (std::strncmp(existing.name.data(), candidate.data(),
                             existing.name.size()) == 0) used[number - 1] = true;
        }
        vault::crypto::CryptoService::secure_zero(&existing, sizeof(existing));
    }
    for (std::size_t number = 1; number <= maximum; ++number) {
        if (used[number - 1]) continue;
        std::snprintf(output, capacity, "RAPIDA %02u/%02u/%02u-%02u",
                      static_cast<unsigned>(date.day),
                      static_cast<unsigned>(date.month),
                      static_cast<unsigned>(date.year),
                      static_cast<unsigned>(number));
        return ESP_OK;
    }
    return ESP_ERR_NOT_FOUND;
}

void ProductController::add_quick_account() {
    if (!session_active_) return;
    creation_uncertain_ = false;
    backup_reminder_result_ = ESP_OK;
    if (repository_.count() >= vault::repository::AccountRepository::kMaxAccounts) {
        notice("LIMITE ALCANZADO", "MAXIMO 31 CUENTAS");
        return;
    }
    quick_account::Date date{};
    esp_err_t result = quick_account::read_date(date);
    if (result != ESP_OK) {
        notice("RELOJ NO DISPONIBLE", esp_err_to_name(result), "REVISE FECHA RTC");
        return;
    }
    vault::repository::Account account{};
    result = make_quick_account_name(date, account.name.data(), account.name.size());
    if (result == ESP_OK) {
        copy_text(account.username.data(), account.username.size(), "usuario rapido");
        // Mismo generador existente; 20 es la longitud predeterminada del producto.
        result = password_generator_.generate(20, account.password.data(),
                                              account.password.size());
    }
    if (!session_active_) {
        vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
        return;
    }
    if (result == ESP_OK) {
        std::size_t slot = 0;
        while (slot < vault::repository::AccountRepository::kMaxAccounts &&
               repository_.occupied(slot)) ++slot;
        if (slot == vault::repository::AccountRepository::kMaxAccounts) {
            result = ESP_ERR_INVALID_STATE;
        } else {
            account.created_at = static_cast<std::uint64_t>(esp_timer_get_time());
            account.updated_at = account.created_at;
            result = write_new_account(slot, account);
        }
    }
    record_event(vault::audit::Event::AccountWritten, result, vault::audit::Detail::AccountQuick);
    notice(result == ESP_OK ? "CUENTA GUARDADA" : "FALLO AL GUARDAR",
           esp_err_to_name(result), result == ESP_OK ? account.name.data() : "");
    vault::crypto::CryptoService::secure_zero(&account, sizeof(account));
    account_creation_finished(result);
}

void ProductController::load_backup_reminder(const std::uint8_t* vault_key) {
    backup_reminder_ = BackupReminder{};
    // Domain-separated identifier of the authenticated vault, not its key.
    constexpr char label[] = "vault-backup-reminder-v1";
    std::array<std::uint8_t, BackupReminder::kIdentitySize> identity{};
    backup_reminder_result_ = crypto_.hmac_sha256(
        vault_key, vault::crypto::kAes256KeySize,
        reinterpret_cast<const std::uint8_t*>(label), sizeof(label) - 1,
        identity.data());
    if (backup_reminder_result_ == ESP_OK) {
        backup_reminder_result_ = backup_reminder_.load(
            identity.data(), repository_.generation(), repository_.occupied_mask());
    }
    vault::crypto::CryptoService::secure_zero(identity.data(), identity.size());
    creation_uncertain_ = false;
    led_.set_backup_pending(backup_reminder_.pending() || backup_reminder_result_ != ESP_OK);
}

esp_err_t ProductController::write_new_account(
    const std::size_t slot, const vault::repository::Account& account) {
    if (!session_active_ || !repository_.mounted() ||
        slot >= vault::repository::AccountRepository::kMaxAccounts || repository_.occupied(slot))
        return ESP_ERR_INVALID_STATE;
    if (backup_reminder_result_ != ESP_OK) {
        creation_uncertain_ = true;
        return backup_reminder_result_;
    }
    backup_reminder_result_ = backup_reminder_.begin_creation(repository_.generation(), slot);
    esp_err_t result = backup_reminder_result_;
    if (result == ESP_OK) {
        result = repository_.write(slot, account);
        if (result == ESP_OK) {
            backup_reminder_result_ = backup_reminder_.finish_creation(
                repository_.generation(), repository_.occupied_mask());
        }
    }
    // A failed write can have published one EEPROM index. Remount before any
    // later mutation; the persisted intent is resolved from authenticated data.
    creation_uncertain_ = result != ESP_OK || backup_reminder_result_ != ESP_OK;
    led_.set_backup_pending(backup_reminder_.pending());
    return result;  // A saved account remains a success even if counter commit failed.
}

void ProductController::account_creation_finished(const esp_err_t result) {
    if (backup_reminder_result_ != ESP_OK && session_active_) {
        notice("AVISO NO GUARDADO", esp_err_to_name(backup_reminder_result_),
               "DESBLOQUEE DE NUEVO");
    } else if (creation_uncertain_ && session_active_) {
        notice("REVISE EL GUARDADO", "DESBLOQUEE DE NUEVO", "SE CONSERVAN DATOS");
    }
    if (creation_uncertain_) {
        lock_session();
        return;
    }
    if (result == ESP_OK && session_active_) offer_backup_reminder();
}

void ProductController::offer_backup_reminder() {
    if (!session_active_ || (!backup_reminder_.pending() && backup_reminder_result_ == ESP_OK))
        return;
    const char* choices[]{"RESPALDAR AHORA", "MAS TARDE"};
    std::size_t selected = 0;
    char counter[32]{};
    if (backup_reminder_result_ != ESP_OK || backup_reminder_.error() != ESP_OK) {
        copy_text(counter, sizeof(counter), "AVISO SIN GUARDAR");
    } else {
        std::snprintf(counter, sizeof(counter), "%lu CAMBIOS / 2 AMARIL.",
                      static_cast<unsigned long>(backup_reminder_.count()));
    }
    while (session_active_) {
        vault::ui::UiFrame frame{};
        frame.header = "RESPALDO PENDIENTE";
        frame.line1 = choices[selected];
        frame.line2 = choices[1 - selected];
        frame.footer_text = counter;
        frame.selected_line = 0;
        frame.body_alignment = vault::ui::TextAlign::Left;
        display_.render_frame(frame);
        vault::domain::Event event{};
        if (!next_event(event, true)) return;
        if (event == vault::domain::Event::RotateClockwise ||
            event == vault::domain::Event::RotateCounterClockwise) selected ^= 1;
        else if (event == vault::domain::Event::Select ||
                 event == vault::domain::Event::DoubleSelect ||
                 event == vault::domain::Event::LongSelect) {
            if (selected == 0) recovery_sd_backup_menu();
            return;
        }
    }
}

std::size_t ProductController::choose_password_length() {
    std::size_t length = 20;
    while (true) {
        char value[22]{};
        std::snprintf(value, sizeof(value), "%u CARACTERES", static_cast<unsigned>(length));
        display_.render_lines("LONGITUD", value, "RANGO 16 A 64", "PULSE ACEPTA");
        vault::domain::Event event{};
        if (!next_event(event, session_active_)) return 20;
        if (event == vault::domain::Event::RotateClockwise && length < 64) length++;
        else if (event == vault::domain::Event::RotateCounterClockwise && length > 16) length--;
        else if (event == vault::domain::Event::Select ||
                 event == vault::domain::Event::DoubleSelect ||
                 event == vault::domain::Event::LongSelect) return length;
    }
}

void ProductController::reveal_temporarily(const char* secret) {
    if (secret == nullptr || !session_active_) return;
    record_event(vault::audit::Event::SecretRevealed);
    show_account_value(secret, true);
}

void ProductController::show_account_value(const char* value, const bool password) {
    if (value == nullptr || !session_active_) return;
    constexpr std::int64_t kVisibleUs = 30'000'000;
    constexpr std::int64_t kPageUs = 2'000'000;
    const std::size_t length = std::strlen(value);
    const std::size_t pages = std::max<std::size_t>(1, (length + 19) / 20);
    const auto start = esp_timer_get_time();
    auto next_page = start + kPageUs;
    std::size_t page = 0, drawn_page = SIZE_MAX;
    std::uint32_t drawn_seconds = UINT32_MAX;
    while (session_active_) {
        service_authentication_maintenance();
        if ((xTaskGetTickCount() - last_activity_) >= pdMS_TO_TICKS(kSessionTimeoutMs)) {
            session_active_ = false;
            break;
        }
        const auto now = esp_timer_get_time();
        if (password && now - start >= kVisibleUs) break;
        if (password && pages > 1 && now >= next_page) {
            page = (page + 1) % pages;
            next_page = now + kPageUs;
        }
        const auto seconds = password
            ? static_cast<std::uint32_t>((kVisibleUs - (now - start) + 999'999) / 1'000'000)
            : 0U;
        if (page != drawn_page || seconds != drawn_seconds) {
            char part[21]{};
            const auto offset = std::min(length, page * 20);
            std::memcpy(part, value + offset, std::min<std::size_t>(20, length - offset));
            char counter[24]{}, footer[24]{};
            std::snprintf(counter, sizeof(counter), "PAG %u/%u",
                          static_cast<unsigned>(page + 1), static_cast<unsigned>(pages));
            if (password) std::snprintf(footer, sizeof(footer), "CIERRA EN 00:%02u",
                                       static_cast<unsigned>(seconds));
            display_.render_lines(password ? "CLAVE VISIBLE" : "USUARIO", part,
                                  counter, password ? footer : "GIRE/PULSE VOLVER");
            vault::crypto::CryptoService::secure_zero(part, sizeof(part));
            drawn_page = page;
            drawn_seconds = seconds;
        }
        vault::domain::Event event{};
        if (!events_.receive(event, pdMS_TO_TICKS(100))) continue;
        if (event == vault::domain::Event::Logout ||
            event == vault::domain::Event::InactivityTimeout) {
            session_active_ = false;
            break;
        }
        mark_activity();
        if (event == vault::domain::Event::Select ||
            event == vault::domain::Event::DoubleSelect ||
            event == vault::domain::Event::LongSelect) break;
        if (event == vault::domain::Event::RotateClockwise) page = (page + 1) % pages;
        else if (event == vault::domain::Event::RotateCounterClockwise)
            page = (page + pages - 1) % pages;
        next_page = esp_timer_get_time() + kPageUs;
    }
    display_.clear_sensitive();
}

void ProductController::pbkdf2_progress(void* context, std::uint32_t iterations,
                                         bool starting) {
    auto* controller = static_cast<ProductController*>(context);
    if (starting) {
        char count[22]{};
        std::snprintf(count, sizeof(count), "%lu ITERACIONES", static_cast<unsigned long>(iterations));
        controller->display_.render_lines("DERIVANDO CLAVE", count, "ESPERE", "NO DESCONECTE");
    } else {
        // Las pulsaciones durante la espera no confirman el siguiente dialogo.
        vault::domain::Event event{};
        bool logout = false;
        while (controller->events_.receive(event, 0))
            logout = logout || event == vault::domain::Event::Logout;
        if (logout) static_cast<void>(controller->events_.post(vault::domain::Event::Logout));
        controller->mark_activity();
    }
}

void ProductController::recovery_sd_backup_menu() {
    if (!session_active_) return;
    const vault::backup::SdSpiPinMap* const pins = recovery_sdspi_pin_map();
    if (pins == nullptr) {
        notice("MICROSD DESHABILITADA", "ACTIVE PERFIL GPIO", "AL COMPILAR");
        return;
    }
    bool recovery_exists = false;
    esp_err_t result = recovery_configuration_.record_exists(recovery_exists);
    if (result != ESP_OK || !recovery_exists) {
        notice("RECOVERY NO ACTIVA",
               result == ESP_OK ? "NO FUE CONFIGURADA"
                                : esp_err_to_name(result));
        return;
    }
    if (!confirm("SINCRONIZAR MICROSD?")) {
        return;
    }

    notice("INSERTE MICROSD", "AREA RAW DEDICADA", "LUEGO CONTINUE");
    if (!session_active_) return;
    led_.set(vault::led::Status::Authenticating);  // Busy indication overrides reminder.
    result = recovery_sd_.initialize(*pins);
    if (result == ESP_OK) {
        result = recovery_backup_store_.validate_media();
    }
    if (result == ESP_ERR_INVALID_CRC || result == ESP_ERR_INVALID_VERSION ||
        result == ESP_ERR_INVALID_SIZE) {
        if (confirm("FORMATEAR AREA RAW?") &&
            confirm("CONFIRMA FORMATEO?")) {
            result = recovery_backup_store_.format_media();
            if (result == ESP_OK) {
                result = recovery_backup_store_.validate_media();
            }
        } else {
            result = ESP_ERR_INVALID_STATE;
        }
    }

    auto* image = result == ESP_OK
                      ? allocate_sensitive_buffer(vault::backup::kRecoveryImageSize)
                      : nullptr;
    auto* comparison =
        result == ESP_OK
            ? allocate_sensitive_buffer(vault::backup::kRecoveryImageSize)
            : nullptr;
    auto* verification =
        result == ESP_OK
            ? allocate_sensitive_buffer(vault::backup::kRecoveryImageSize)
            : nullptr;
    if (result == ESP_OK &&
        (image == nullptr || comparison == nullptr || verification == nullptr)) {
        result = ESP_ERR_NO_MEM;
    }

    vault::backup::RecoveryBackupSyncResult sync_result{};
    if (result == ESP_OK && !session_active_) result = ESP_ERR_INVALID_STATE;
    if (result == ESP_OK) {
        display_.render_lines("SINCRONIZANDO", "MICROSD RAW",
                              "COMMIT A/B", "NO DESCONECTE");
        result = recovery_synchronization_.synchronize_explicit(
            image, vault::backup::kRecoveryImageSize, comparison,
            vault::backup::kRecoveryImageSize, verification,
            vault::backup::kRecoveryImageSize, sync_result);
    }

    recovery_sd_.shutdown();
    wipe_and_free(image, vault::backup::kRecoveryImageSize);
    wipe_and_free(comparison, vault::backup::kRecoveryImageSize);
    wipe_and_free(verification, vault::backup::kRecoveryImageSize);
    esp_err_t reminder_result = ESP_OK;
    if (result == ESP_OK) {
        reminder_result = sync_result.metadata.generation == repository_.generation()
                              ? backup_reminder_.backup_verified()
                              : ESP_ERR_INVALID_STATE;
        backup_reminder_result_ = reminder_result;
    }
    led_.set_backup_pending(backup_reminder_.pending() || backup_reminder_result_ != ESP_OK);
    led_.set(session_active_ ? vault::led::Status::SessionActive : vault::led::Status::Locked);
    record_event(vault::audit::Event::BackupCreated, result,
                 result != ESP_OK ? vault::audit::Detail::None :
                 (sync_result.written ? vault::audit::Detail::BackupWritten : vault::audit::Detail::BackupUnchanged));
    if (!session_active_) return;
    if (result == ESP_OK) {
        notice(sync_result.written ? "MICROSD ACTUALIZADA"
                                   : "MICROSD SIN CAMBIOS",
               "RESPALDO VERIFICADO");
        if (reminder_result != ESP_OK && session_active_) {
            notice("AVISO NO GUARDADO", esp_err_to_name(reminder_result),
                   "RESPALDO VERIFICADO");
        }
    } else {
        notice("FALLO MICROSD", esp_err_to_name(result),
               "REVISE TARJETA");
    }
}


void ProductController::diagnostics_menu() {
    const auto health = repository_.health();
    char eeprom_line[22]{};
    std::snprintf(eeprom_line,
                  sizeof(eeprom_line),
                  "EEPROM P:%s R:%s",
                  health.primary_present ? "OK" : "NO",
                  health.backup_present ? "OK" : "NO");
    char counts[22]{};
    std::snprintf(counts,
                  sizeof(counts),
                  "CTA:%u G:%u P:%u",
                  static_cast<unsigned>(repository_.count()),
                  static_cast<unsigned>(audit_.saved_count()),
                  static_cast<unsigned>(audit_.pending_count()));
    notice("DIAGNOSTICO", eeprom_line,
           health.synchronized ? "REPLICA SINCRONIZADA" : "REPLICA DEGRADADA",
           counts);
    notice("INTERFACES",
           fingerprint_.credentials_out_of_sync()
               ? "FPM DESINCRONIZADO"
               : (fingerprint_.ready() ? "FPM10A CONECTADO" : "FPM10A AUSENTE"),
           usb_.connected() ? "USB CONECTADO" : "USB DESCONECTADO",
           layout_ == vault::usb::KeyboardLayout::UnitedStates ? "TECLADO US" : "TECLADO LATAM");
    if (session_active_) audit_menu();
}

void ProductController::record_event(const vault::audit::Event event,
                                     const esp_err_t result,
                                     const vault::audit::Detail detail) {
    if (!audit_.initialized()) {
        if (audit_unavailable_events_ != UINT32_MAX) ++audit_unavailable_events_;
        ESP_LOGW("audit", "Evento %u no registrado; auditoria no disponible",
                 static_cast<unsigned>(event));
        return;
    }
    const esp_err_t saved = audit_.append(event, result, static_cast<std::uint16_t>(detail));
    if (saved != ESP_OK) {
        ESP_LOGW("audit", "Evento %u pendiente: %s", static_cast<unsigned>(event),
                 esp_err_to_name(saved));
    }
}

void ProductController::audit_menu() {
    while (session_active_) {
        const char* choices[]{"VER LOGS", "ESTADO", "REINTENTAR GUARDADO",
                              "REINICIAR LOG INVALIDO", "VOLVER"};
        const auto choice = choose("LOGS", choices, 5);
        if (choice == kCancelled || choice == 4 || !session_active_) return;
        if (choice == 0) {
            audit_viewer();
        } else if (choice == 1) {
            const auto state = audit_.state();
            char counts[22]{}, lost[22]{};
            std::snprintf(counts, sizeof(counts), "GUARD:%u PEND:%u",
                          static_cast<unsigned>(audit_.saved_count()),
                          static_cast<unsigned>(audit_.pending_count()));
            notice("ESTADO LOGS", counts,
                   state == vault::audit::State::Ready ? "GUARDADO OK" :
                   state == vault::audit::State::Pending ? "PENDIENTE O ERROR" :
                   state == vault::audit::State::NeedsReset ? "FORMATO NO UTILIZABLE" :
                   "NO DISPONIBLE", esp_err_to_name(audit_.last_error()));
            if (!session_active_) return;
            std::snprintf(counts, sizeof(counts), "OMITIDOS:%lu",
                          static_cast<unsigned long>(audit_unavailable_events_));
            std::snprintf(lost, sizeof(lost), "PERDIDOS:%lu",
                          static_cast<unsigned long>(audit_.overwritten_pending()));
            notice("SESION DE ARRANQUE", counts, lost,
                   audit_.migrated() ? "MIGRADO DESDE V1" : "PULSE PARA SEGUIR");
        } else if (choice == 2 && confirm("REINTENTAR LOGS?")) {
            const auto result = audit_.initialized() ? audit_.flush() : audit_.initialize();
            notice(result == ESP_OK ? "LOGS GUARDADOS" : "FALLO AUDITORIA",
                   esp_err_to_name(result));
        } else if (choice == 3) {
            if (audit_.state() != vault::audit::State::NeedsReset) {
                notice("REINICIO NO APLICA", "SOLO LOG INVALIDO");
            } else if (confirm("REINICIAR HISTORIAL?") &&
                       confirm("ARCHIVAR Y REINICIAR?")) {
                const auto result = audit_.reset_explicit();
                notice(result == ESP_OK ? "LOGS REINICIADOS" : "NO SE REINICIO",
                       esp_err_to_name(result),
                       "ORIGINAL CONSERVADO");
            }
        }
    }
}

void ProductController::audit_viewer() {
    if (!audit_.initialized() || audit_.count() == 0) {
        notice("LOGS NO DISPONIBLES", esp_err_to_name(audit_.last_error()));
        return;
    }
    std::size_t offset = 0;
    unsigned page = 0;
    while (session_active_) {
        vault::audit::Entry entry{};
        const auto result = audit_.read_newest(offset, entry);
        if (result != ESP_OK) { notice("FALLO LEER LOG", esp_err_to_name(result)); return; }
        char title[22]{}, line1[22]{}, line2[40]{};
        std::snprintf(title, sizeof(title), "LOG %u/%u %s", static_cast<unsigned>(offset+1),
                      static_cast<unsigned>(audit_.count()), audit_.entry_pending(offset) ? "PEND" : "GUARD");
        if (page == 0) {
            copy_text(line1, sizeof(line1), vault::audit::event_name(entry.event));
            copy_text(line2, sizeof(line2), esp_err_to_name(entry.result));
        } else if (page == 1) {
            copy_text(line1, sizeof(line1), entry.time_valid ? "FECHA RTC LOCAL" : "SIN FECHA VALIDA");
            if (entry.time_valid) {
                std::snprintf(line2, sizeof(line2), "%02u/%02u/%04u %02u:%02u:%02u",
                              entry.time.day, entry.time.month, entry.time.year,
                              entry.time.hour, entry.time.minute, entry.time.second);
            } else copy_text(line2, sizeof(line2), "VER TIEMPO ARRANQUE");
        } else if (page == 2) {
            std::snprintf(line1, sizeof(line1), "ARRANQUE:%lu", static_cast<unsigned long>(entry.boot_number));
            std::snprintf(line2, sizeof(line2), "%llu MS", static_cast<unsigned long long>(entry.monotonic_ms));
        } else {
            const auto detail = static_cast<vault::audit::Detail>(entry.detail_code);
            const char* label = "SIN DETALLE";
            if (entry.event == vault::audit::Event::HidTyped) {
                label = detail == vault::audit::Detail::HidCombined ? "USUARIO Y CLAVE" :
                        detail == vault::audit::Detail::HidUsername ? "SOLO USUARIO" :
                        detail == vault::audit::Detail::HidPassword ? "SOLO CONTRASENA" : "HID LEGADO";
            } else if (entry.event == vault::audit::Event::AccountWritten) {
                label = detail == vault::audit::Detail::AccountNormal ? "CUENTA NORMAL" :
                        detail == vault::audit::Detail::AccountQuick ? "CUENTA RAPIDA" : "CUENTA LEGADA";
            } else if (entry.event == vault::audit::Event::AccountEdited) {
                label = "CAMPOS N U C URL NOTA"; // D: 0x100 | bits 1,2,4,8,16.
            } else if (entry.event == vault::audit::Event::BackupCreated) {
                label = detail == vault::audit::Detail::BackupWritten ? "SD ACTUALIZADA" :
                        detail == vault::audit::Detail::BackupUnchanged ? "SD SIN CAMBIOS" : "SIN DETALLE";
            } else if (entry.event == vault::audit::Event::MirrorRepaired) {
                label = entry.detail_code == 1 ? "REPARADA PRINCIPAL" :
                        entry.detail_code == 2 ? "REPARADA RESPALDO" : "REPARADAS P Y R";
            } else if (entry.event == vault::audit::Event::AuthenticationFailure) {
                label = detail == vault::audit::Detail::MasterPassword ? "CLAVE MAESTRA" :
                        detail == vault::audit::Detail::Fingerprint ? "HUELLA" : "SIN DETALLE";
            }
            std::snprintf(line1, sizeof(line1), "%s", label);
            std::snprintf(line2, sizeof(line2), "R:%08lX D:%u", static_cast<unsigned long>(static_cast<std::uint32_t>(entry.result)), entry.detail_code);
        }
        display_.render_lines(title, line1, line2, "PULSE DATOS MANT SALE");
        vault::domain::Event event{};
        if (!next_event(event, true)) return;
        if (event == vault::domain::Event::LongSelect) return;
        if (event == vault::domain::Event::Select || event == vault::domain::Event::DoubleSelect) page = (page + 1) % 4;
        if (event == vault::domain::Event::RotateClockwise && offset+1 < audit_.count()) { ++offset; page=0; }
        if (event == vault::domain::Event::RotateCounterClockwise && offset>0) { --offset; page=0; }
    }
}

void ProductController::recovery_menu() {
    std::array<char, vault::auth::AuthenticationService::kMaxPasswordSize + 1>
        password{};
    if (edit_text("CLAVE RECUPERAR", password.data(), password.size(), 1, true) !=
        EditResult::Accepted) return;
    esp_err_t result = authentication_.verify_master_password(
        password.data(), std::strlen(password.data()));
    vault::crypto::CryptoService::secure_zero(password.data(), password.size());
    if (result != ESP_OK || !confirm("BORRAR HUELLA?") ||
        !confirm("CONFIRMAR BORRADO?")) {
        authentication_.lock();
        return;
    }
    result = set_recovery_pending(true);
    authentication_.lock();
    if (result == ESP_OK) {
        display_.render_lines("RECUPERACION LISTA", "REINICIANDO", "UNIDAD PRINCIPAL", "");
        vTaskDelay(pdMS_TO_TICKS(1'000));
        esp_restart();
    }
}


void ProductController::usb_disconnected(void* context) {
    auto* controller = static_cast<ProductController*>(context);
    if (controller != nullptr) {
        static_cast<void>(controller->events_.post(vault::domain::Event::Logout));
    }
}

}  // namespace vault::product
