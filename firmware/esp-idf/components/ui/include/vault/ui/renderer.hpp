/**
 * @file renderer.hpp
 * @brief Canvas monocromo y renderizador de UiFrame.
 * @ingroup user_interface
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "vault/ui/frame.hpp"

namespace vault::ui {

inline constexpr int kDisplayWidth = 128;
inline constexpr int kDisplayHeight = 32;
inline constexpr int kDisplayPageHeight = 8;
inline constexpr std::size_t kFramebufferSize = kDisplayWidth * kDisplayHeight / 8;

using Framebuffer = std::array<std::uint8_t, kFramebufferSize>;

/** @brief Operacion que se aplica al modificar un pixel monocromo. */
enum class PixelMode : std::uint8_t {
    Clear,
    Set,
    Invert,
};

/** @brief Primitivas de dibujo recortadas a los limites del framebuffer. */
class Canvas {
public:
    explicit Canvas(Framebuffer& framebuffer) : framebuffer_(framebuffer) {}

    void clear(PixelMode mode = PixelMode::Clear);
    void pixel(int x, int y, PixelMode mode = PixelMode::Set);
    [[nodiscard]] bool pixel_is_set(int x, int y) const;
    void horizontal_line(int x, int y, int width, PixelMode mode = PixelMode::Set);
    void vertical_line(int x, int y, int height, PixelMode mode = PixelMode::Set);
    void fill_rect(int x,
                   int y,
                   int width,
                   int height,
                   PixelMode mode = PixelMode::Set);
    void frame(int x,
               int y,
               int width,
               int height,
               PixelMode mode = PixelMode::Set);

private:
    Framebuffer& framebuffer_;
};

/** @brief Convierte un UiFrame en el framebuffer monocromo del producto. */
class Renderer {
public:
    explicit Renderer(Framebuffer& framebuffer) : canvas_(framebuffer) {}

    /** @brief Dibuja sincronicamente una vista completa. */
    void render(const UiFrame& frame);

    /** @brief Sobrescribe el framebuffer para retirar contenido sensible. */
    void clear_sensitive();

private:
    Canvas canvas_;
};

}  // namespace vault::ui
