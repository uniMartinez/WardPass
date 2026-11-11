#include "vault/ui/display.hpp"

#include <array>

#include "esp_log.h"

namespace vault::ui {
namespace {
constexpr char kTag[] = "vault_display";
constexpr std::array<const char*, 7> kMainMenu{
    "Buscar cuenta",
    "Anadir cuenta",
    "Generar password",
    "Respaldar",
    "Restaurar",
    "Diagnostico",
    "Cerrar sesion",
};
}

esp_err_t LogDisplay::initialize() {
    return ESP_OK;
}

void LogDisplay::render_frame(const UiFrame& frame) {
    ESP_LOGI(kTag,
             "Frame: %s | %s | %s | footer=%s | selected=%d | progress=%u",
             frame.header == nullptr ? "" : frame.header,
             frame.line1 == nullptr ? "" : frame.line1,
             frame.line2 == nullptr ? "" : frame.line2,
             frame.footer_text == nullptr ? "" : frame.footer_text,
             static_cast<int>(frame.selected_line),
             static_cast<unsigned>(frame.progress));
}

void LogDisplay::render_locked(const char* firmware_version) {
    UiFrame frame{};
    frame.header = "GESTOR BLOQUEADO";
    frame.line1 = "DESBLOQUEAR";
    frame.line2 = "RECUPERACION";
    frame.footer_text = firmware_version == nullptr ? "" : firmware_version;
    frame.selected_line = 0;
    frame.header_icon = IconKind::Lock;
    render_frame(frame);
}

void LogDisplay::render_main_menu(const std::size_t selected_item) {
    if (selected_item >= kMainMenu.size()) {
        ESP_LOGE(kTag, "Indice de menu fuera de rango");
        return;
    }
    ESP_LOGI(kTag,
             "Pantalla: MENU PRINCIPAL | opcion=%u | %s",
             static_cast<unsigned>(selected_item),
             kMainMenu[selected_item]);
}

void LogDisplay::render_feature_unavailable() {
    ESP_LOGW(kTag, "Funcion no disponible en el recorrido minimo");
}

void LogDisplay::render_lines(const char* line0,
                              const char* line1,
                              const char* line2,
                              const char* line3) {
    UiFrame frame{};
    frame.header = line0 == nullptr ? "" : line0;
    frame.line1 = line1 == nullptr ? "" : line1;
    frame.line2 = line2 == nullptr ? "" : line2;
    frame.footer_text = line3 == nullptr ? "" : line3;
    render_frame(frame);
}

void LogDisplay::clear_sensitive() {
    // No secret-bearing buffers exist in this minimal phase. The call remains
    // explicit so later adapters cannot omit the lifecycle boundary.
    ESP_LOGD(kTag, "Contenido sensible limpiado");
}

}  // namespace vault::ui
