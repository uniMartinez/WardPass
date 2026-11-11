#include "ui_internal.hpp"

namespace vault::ui::detail {
namespace {

void draw_lock(Canvas& canvas, const int x, const int y, const PixelMode mode) {
    canvas.horizontal_line(x + 2, y, 4, mode);
    canvas.pixel(x + 1, y + 1, mode);
    canvas.pixel(x + 6, y + 1, mode);
    canvas.vertical_line(x + 1, y + 2, 2, mode);
    canvas.vertical_line(x + 6, y + 2, 2, mode);
    canvas.fill_rect(x, y + 3, 8, 5, mode);
}

void draw_warning(Canvas& canvas, const int x, const int y, const PixelMode mode) {
    canvas.pixel(x + 3, y, mode);
    canvas.pixel(x + 4, y, mode);
    canvas.horizontal_line(x + 2, y + 1, 4, mode);
    canvas.horizontal_line(x + 2, y + 2, 4, mode);
    canvas.horizontal_line(x + 1, y + 3, 6, mode);
    canvas.horizontal_line(x + 1, y + 4, 6, mode);
    canvas.horizontal_line(x, y + 5, 8, mode);
    canvas.horizontal_line(x, y + 6, 8, mode);
    canvas.pixel(x + 3, y + 2, PixelMode::Clear);
    canvas.pixel(x + 4, y + 2, PixelMode::Clear);
    canvas.pixel(x + 3, y + 3, PixelMode::Clear);
    canvas.pixel(x + 4, y + 3, PixelMode::Clear);
    canvas.pixel(x + 3, y + 5, PixelMode::Clear);
    canvas.pixel(x + 4, y + 5, PixelMode::Clear);
}

void draw_check(Canvas& canvas, const int x, const int y, const PixelMode mode) {
    canvas.pixel(x, y + 4, mode);
    canvas.pixel(x + 1, y + 5, mode);
    canvas.pixel(x + 2, y + 6, mode);
    canvas.pixel(x + 3, y + 5, mode);
    canvas.pixel(x + 4, y + 4, mode);
    canvas.pixel(x + 5, y + 3, mode);
    canvas.pixel(x + 6, y + 2, mode);
    canvas.pixel(x + 7, y + 1, mode);
}

void draw_usb(Canvas& canvas, const int x, const int y, const PixelMode mode) {
    canvas.vertical_line(x + 3, y + 1, 6, mode);
    canvas.pixel(x + 2, y + 1, mode);
    canvas.pixel(x + 3, y, mode);
    canvas.pixel(x + 4, y + 1, mode);
    canvas.horizontal_line(x + 3, y + 3, 3, mode);
    canvas.pixel(x + 6, y + 2, mode);
    canvas.pixel(x + 6, y + 3, mode);
    canvas.pixel(x + 3, y + 5, mode);
    canvas.pixel(x + 2, y + 6, mode);
    canvas.pixel(x + 4, y + 6, mode);
    canvas.horizontal_line(x + 2, y + 7, 3, mode);
}

void draw_spinner(Canvas& canvas,
                  const int x,
                  const int y,
                  const std::uint8_t phase,
                  const PixelMode mode) {
    constexpr int positions[8][2]{{3, 0}, {5, 1}, {6, 3}, {5, 5},
                                  {3, 6}, {1, 5}, {0, 3}, {1, 1}};
    const std::uint8_t current = static_cast<std::uint8_t>(phase % 8);
    for (std::uint8_t offset = 0; offset < 3; ++offset) {
        const std::uint8_t index = static_cast<std::uint8_t>((current + 8 - offset) % 8);
        canvas.pixel(x + positions[index][0], y + positions[index][1], mode);
    }
}

void draw_fingerprint(Canvas& canvas,
                      const int x,
                      const int y,
                      const std::uint8_t phase,
                      const PixelMode mode) {
    // Four procedural layers allow a scan animation without storing frames.
    canvas.horizontal_line(x + 4, y, 4, mode);
    canvas.horizontal_line(x + 2, y + 1, 2, mode);
    canvas.horizontal_line(x + 8, y + 1, 2, mode);
    canvas.pixel(x + 1, y + 2, mode);
    canvas.pixel(x + 10, y + 2, mode);
    canvas.vertical_line(x, y + 3, 4, mode);
    canvas.vertical_line(x + 11, y + 3, 4, mode);

    if (phase % 4 >= 1) {
        canvas.horizontal_line(x + 4, y + 2, 4, mode);
        canvas.pixel(x + 3, y + 3, mode);
        canvas.pixel(x + 8, y + 3, mode);
        canvas.vertical_line(x + 2, y + 4, 4, mode);
        canvas.vertical_line(x + 9, y + 4, 4, mode);
    }
    if (phase % 4 >= 2) {
        canvas.horizontal_line(x + 4, y + 4, 4, mode);
        canvas.pixel(x + 3, y + 5, mode);
        canvas.pixel(x + 8, y + 5, mode);
        canvas.vertical_line(x + 4, y + 6, 4, mode);
        canvas.vertical_line(x + 7, y + 6, 4, mode);
    }
    if (phase % 4 >= 3) {
        canvas.vertical_line(x + 5, y + 6, 5, mode);
        canvas.pixel(x + 6, y + 6, mode);
        canvas.pixel(x + 3, y + 9, mode);
        canvas.pixel(x + 8, y + 9, mode);
        canvas.pixel(x + 2, y + 10, mode);
        canvas.pixel(x + 9, y + 10, mode);
    }
}

}  // namespace

void draw_icon(Canvas& canvas,
               const IconKind icon,
               const int x,
               const int y,
               const std::uint8_t phase,
               const PixelMode mode) {
    switch (icon) {
        case IconKind::None: break;
        case IconKind::Fingerprint: draw_fingerprint(canvas, x, y, phase, mode); break;
        case IconKind::Lock: draw_lock(canvas, x, y, mode); break;
        case IconKind::Warning: draw_warning(canvas, x, y, mode); break;
        case IconKind::Check: draw_check(canvas, x, y, mode); break;
        case IconKind::Usb: draw_usb(canvas, x, y, mode); break;
        case IconKind::Spinner: draw_spinner(canvas, x, y, phase, mode); break;
    }
}

}  // namespace vault::ui::detail
