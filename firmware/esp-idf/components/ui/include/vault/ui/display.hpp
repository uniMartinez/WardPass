/**
 * @file display.hpp
 * @brief Contrato de pantalla y adaptadores de log y SSD1306.
 * @ingroup user_interface
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "vault/ui/frame.hpp"
#include "vault/ui/renderer.hpp"

namespace vault::ui {

/**
 * @brief Contrato de salida para las pantallas del producto.
 * @security clear_sensitive() debe retirar de la salida cualquier secreto que
 * haya sido mostrado durante una sesion.
 */
class Display {
public:
    virtual ~Display() = default;

    [[nodiscard]] virtual esp_err_t initialize() = 0;
    virtual void render_frame(const UiFrame& frame) = 0;
    virtual void render_locked(const char* firmware_version) = 0;
    virtual void render_main_menu(std::size_t selected_item) = 0;
    virtual void render_feature_unavailable() = 0;
    virtual void render_lines(const char* line0,
                              const char* line1,
                              const char* line2,
                              const char* line3) = 0;
    virtual void clear_sensitive() = 0;
};

/** @brief Implementacion de diagnostico que representa pantallas en el log. */
class LogDisplay final : public Display {
public:
    [[nodiscard]] esp_err_t initialize() override;
    void render_frame(const UiFrame& frame) override;
    void render_locked(const char* firmware_version) override;
    void render_main_menu(std::size_t selected_item) override;
    void render_feature_unavailable() override;
    void render_lines(const char* line0,
                      const char* line1,
                      const char* line2,
                      const char* line3) override;
    void clear_sensitive() override;
};

/** @brief Adaptador de la OLED SSD1306 de 128 por 32 pixeles. */
class Ssd1306Display final : public Display {
public:
    Ssd1306Display() = default;
    ~Ssd1306Display() override;

    Ssd1306Display(const Ssd1306Display&) = delete;
    Ssd1306Display& operator=(const Ssd1306Display&) = delete;

    /** @return `ESP_OK` si el bus y el panel SSD1306 quedan operativos. */
    [[nodiscard]] esp_err_t initialize() override;
    void render_frame(const UiFrame& frame) override;
    void render_locked(const char* firmware_version) override;
    void render_main_menu(std::size_t selected_item) override;
    void render_feature_unavailable() override;
    void render_lines(const char* line0,
                      const char* line1,
                      const char* line2,
                      const char* line3) override;
    void clear_sensitive() override;

    [[nodiscard]] std::uint8_t address() const;

private:
    void flush();

    void* bus_{nullptr};
    void* panel_io_{nullptr};
    void* panel_{nullptr};
    std::uint8_t address_{0};
    Framebuffer framebuffer_{};
};

}  // namespace vault::ui
