#include "vault/ui/renderer.hpp"

#include <algorithm>

namespace vault::ui {

void Canvas::clear(const PixelMode mode) {
    if (mode == PixelMode::Invert) {
        for (auto& value : framebuffer_) value = static_cast<std::uint8_t>(~value);
        return;
    }
    framebuffer_.fill(mode == PixelMode::Set ? 0xFF : 0x00);
}

void Canvas::pixel(const int x, const int y, const PixelMode mode) {
    if (x < 0 || x >= kDisplayWidth || y < 0 || y >= kDisplayHeight) return;

    const std::size_t index =
        static_cast<std::size_t>((y / kDisplayPageHeight) * kDisplayWidth + x);
    const auto mask = static_cast<std::uint8_t>(1U << (y % kDisplayPageHeight));
    switch (mode) {
        case PixelMode::Clear:
            framebuffer_[index] &= static_cast<std::uint8_t>(~mask);
            break;
        case PixelMode::Set:
            framebuffer_[index] |= mask;
            break;
        case PixelMode::Invert:
            framebuffer_[index] ^= mask;
            break;
    }
}

bool Canvas::pixel_is_set(const int x, const int y) const {
    if (x < 0 || x >= kDisplayWidth || y < 0 || y >= kDisplayHeight) return false;
    const std::size_t index =
        static_cast<std::size_t>((y / kDisplayPageHeight) * kDisplayWidth + x);
    const auto mask = static_cast<std::uint8_t>(1U << (y % kDisplayPageHeight));
    return (framebuffer_[index] & mask) != 0;
}

void Canvas::horizontal_line(const int x,
                             const int y,
                             const int width,
                             const PixelMode mode) {
    if (width <= 0) return;
    const int begin = std::max(0, x);
    const int end = std::min(kDisplayWidth, x + width);
    for (int column = begin; column < end; ++column) pixel(column, y, mode);
}

void Canvas::vertical_line(const int x,
                           const int y,
                           const int height,
                           const PixelMode mode) {
    if (height <= 0) return;
    const int begin = std::max(0, y);
    const int end = std::min(kDisplayHeight, y + height);
    for (int row = begin; row < end; ++row) pixel(x, row, mode);
}

void Canvas::fill_rect(const int x,
                       const int y,
                       const int width,
                       const int height,
                       const PixelMode mode) {
    if (width <= 0 || height <= 0) return;
    const int begin_y = std::max(0, y);
    const int end_y = std::min(kDisplayHeight, y + height);
    for (int row = begin_y; row < end_y; ++row) {
        horizontal_line(x, row, width, mode);
    }
}

void Canvas::frame(const int x,
                   const int y,
                   const int width,
                   const int height,
                   const PixelMode mode) {
    if (width <= 0 || height <= 0) return;
    horizontal_line(x, y, width, mode);
    horizontal_line(x, y + height - 1, width, mode);
    vertical_line(x, y, height, mode);
    vertical_line(x + width - 1, y, height, mode);
}

}  // namespace vault::ui
