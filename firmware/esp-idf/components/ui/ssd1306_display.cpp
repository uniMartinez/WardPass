#include "vault/ui/display.hpp"

#include <array>
#include <cstdio>

#include "driver/i2c_master.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_log.h"

#include "vault/board/pins.hpp"

namespace vault::ui {
namespace {

constexpr char kTag[] = "ssd1306";
constexpr std::uint32_t kBusFrequencyHz = 400'000;
constexpr std::array<const char*, 7> kMainMenu{
    "BUSCAR CUENTA",
    "ANADIR CUENTA",
    "GENERAR CLAVE",
    "RESPALDAR",
    "RESTAURAR",
    "DIAGNOSTICO",
    "CERRAR SESION",
};

}  // namespace

Ssd1306Display::~Ssd1306Display() {
    if (panel_ != nullptr) {
        esp_lcd_panel_del(static_cast<esp_lcd_panel_handle_t>(panel_));
    }
    if (panel_io_ != nullptr) {
        esp_lcd_panel_io_del(static_cast<esp_lcd_panel_io_handle_t>(panel_io_));
    }
    if (bus_ != nullptr) {
        i2c_del_master_bus(static_cast<i2c_master_bus_handle_t>(bus_));
    }
}

esp_err_t Ssd1306Display::initialize() {
    i2c_master_bus_config_t bus_config{};
    bus_config.clk_source = I2C_CLK_SRC_DEFAULT;
    bus_config.i2c_port = vault::board::kOledBusPort;
    bus_config.sda_io_num = vault::board::kOledSda;
    bus_config.scl_io_num = vault::board::kOledScl;
    bus_config.glitch_ignore_cnt = 7;
    bus_config.flags.enable_internal_pullup = true;

    i2c_master_bus_handle_t bus = nullptr;
    esp_err_t result = i2c_new_master_bus(&bus_config, &bus);
    if (result != ESP_OK) {
        return result;
    }
    bus_ = bus;

    for (const std::uint8_t candidate : {std::uint8_t{0x3C}, std::uint8_t{0x3D}}) {
        if (i2c_master_probe(bus, candidate, 20) == ESP_OK) {
            address_ = candidate;
            break;
        }
    }
    if (address_ == 0) {
        return ESP_ERR_NOT_FOUND;
    }

    esp_lcd_panel_io_i2c_config_t io_config{};
    io_config.dev_addr = address_;
    io_config.scl_speed_hz = kBusFrequencyHz;
    io_config.control_phase_bytes = 1;
    io_config.lcd_cmd_bits = 8;
    io_config.lcd_param_bits = 8;
    io_config.dc_bit_offset = 6;

    esp_lcd_panel_io_handle_t panel_io = nullptr;
    result = esp_lcd_new_panel_io_i2c(bus, &io_config, &panel_io);
    if (result != ESP_OK) {
        return result;
    }
    panel_io_ = panel_io;

    esp_lcd_panel_ssd1306_config_t vendor_config{};
    vendor_config.height = 32;
    esp_lcd_panel_dev_config_t panel_config{};
    panel_config.reset_gpio_num = GPIO_NUM_NC;
    panel_config.bits_per_pixel = 1;
    panel_config.vendor_config = &vendor_config;

    esp_lcd_panel_handle_t panel = nullptr;
    result = esp_lcd_new_panel_ssd1306(panel_io, &panel_config, &panel);
    if (result != ESP_OK) {
        return result;
    }
    panel_ = panel;

    if ((result = esp_lcd_panel_reset(panel)) != ESP_OK ||
        (result = esp_lcd_panel_init(panel)) != ESP_OK ||
        // El montaje del producto requiere invertir ambos ejes (giro de 180 grados).
        (result = esp_lcd_panel_mirror(panel, true, true)) != ESP_OK ||
        (result = esp_lcd_panel_disp_on_off(panel, true)) != ESP_OK) {
        return result;
    }

    Renderer(framebuffer_).clear_sensitive();
    flush();
    ESP_LOGI(kTag, "OLED SSD1306 detectada en 0x%02X", address_);
    return ESP_OK;
}

void Ssd1306Display::render_frame(const UiFrame& frame) {
    Renderer(framebuffer_).render(frame);
    flush();
}

void Ssd1306Display::render_locked(const char* firmware_version) {
    UiFrame frame{};
    frame.header = "GESTOR BLOQUEADO";
    frame.line1 = "DESBLOQUEAR";
    frame.line2 = "RECUPERACION";
    frame.footer_text = firmware_version == nullptr ? "" : firmware_version;
    frame.selected_line = 0;
    frame.header_icon = IconKind::Lock;
    frame.body_alignment = TextAlign::Left;
    render_frame(frame);
}

void Ssd1306Display::render_main_menu(const std::size_t selected_item) {
    UiFrame frame{};
    frame.header = "MENU PRINCIPAL";
    if (selected_item < kMainMenu.size()) {
        frame.line1 = kMainMenu[selected_item];
        frame.line2 = kMainMenu[(selected_item + 1) % kMainMenu.size()];
        frame.selected_line = 0;
        frame.body_alignment = TextAlign::Left;
        char counter[8]{};
        std::snprintf(counter,
                      sizeof(counter),
                      "%u DE 7",
                      static_cast<unsigned>(selected_item + 1));
        frame.footer_text = counter;
        render_frame(frame);
        return;
    }
    frame.header_icon = IconKind::Warning;
    frame.line1 = "INDICE INVALIDO";
    render_frame(frame);
}

void Ssd1306Display::render_feature_unavailable() {
    UiFrame frame{};
    frame.header = "FUNCION";
    frame.line1 = "NO DISPONIBLE";
    frame.footer_text = "VOLVER";
    frame.header_icon = IconKind::Warning;
    render_frame(frame);
}

void Ssd1306Display::render_lines(const char* line0,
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

void Ssd1306Display::clear_sensitive() {
    Renderer(framebuffer_).clear_sensitive();
    flush();
}

std::uint8_t Ssd1306Display::address() const {
    return address_;
}

void Ssd1306Display::flush() {
    if (panel_ == nullptr) {
        return;
    }
    const esp_err_t result = esp_lcd_panel_draw_bitmap(
        static_cast<esp_lcd_panel_handle_t>(panel_),
        0,
        0,
        kDisplayWidth,
        kDisplayHeight,
        framebuffer_.data());
    if (result != ESP_OK) {
        ESP_LOGE(kTag, "Fallo al actualizar OLED: %s", esp_err_to_name(result));
    }
}

}  // namespace vault::ui
