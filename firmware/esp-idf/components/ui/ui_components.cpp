#include "ui_internal.hpp"

#include <algorithm>
#include <array>

namespace vault::ui::detail {
namespace {

constexpr std::size_t kFooterTextCapacity = kDisplayWidth / kGlyphAdvance + 1;

std::array<char, kFooterTextCapacity> normalize_footer_text(const char* text) {
    std::array<char, kFooterTextCapacity> normalized{};
    if (text == nullptr) return normalized;

    for (std::size_t index = 0;
         index + 1 < normalized.size() && text[index] != '\0';
         ++index) {
        char character = text[index];
        if (character >= 'a' && character <= 'z') {
            character = static_cast<char>(character - 'a' + 'A');
        }
        normalized[index] = ((character >= 'A' && character <= 'Z') ||
                             (character >= '0' && character <= '9') ||
                             character == ' ' || character == '-')
                                ? character
                                : ' ';
    }
    return normalized;
}

}  // namespace

void draw_header(Canvas& canvas,
                 const char* text,
                 const IconKind icon,
                 const std::uint8_t phase) {
    canvas.fill_rect(0, kHeaderY, kDisplayWidth, kHeaderHeight, PixelMode::Clear);
    const int text_right = icon == IconKind::None ? kDisplayWidth : kDisplayWidth - 11;
    draw_text_aligned(canvas,
                      0,
                      text_right,
                      kHeaderY,
                      text,
                      TextAlign::Center,
                      PixelMode::Set);
    if (icon != IconKind::None) {
        draw_icon(canvas, icon, kDisplayWidth - 9, kHeaderY, phase, PixelMode::Set);
    }
}

void draw_content_line(Canvas& canvas,
                       const int y,
                       const char* text,
                       const bool selected,
                       const int content_left,
                       const TextAlign alignment) {
    const PixelMode background = selected ? PixelMode::Clear : PixelMode::Set;
    const PixelMode foreground = selected ? PixelMode::Set : PixelMode::Clear;
    canvas.fill_rect(0, y, kDisplayWidth, kContentLineHeight, background);

    int left = content_left;
    if (selected) {
        draw_text(canvas, 1, y + 1, ">", foreground, 7);
        left = std::max(left, 8);
    }
    draw_text_aligned(canvas,
                      left,
                      kDisplayWidth - 2,
                      y,
                      text,
                      alignment,
                      foreground);
}

void draw_footer(Canvas& canvas, const UiFrame& frame) {
    canvas.fill_rect(0, kFooterY, kDisplayWidth, kFooterHeight, PixelMode::Clear);
    const auto progress = static_cast<int>(std::min<std::uint8_t>(frame.progress, 100));
    const auto footer_text = normalize_footer_text(frame.footer_text);
    switch (frame.footer_mode) {
        case FooterMode::None:
            break;
        case FooterMode::Text:
        case FooterMode::Countdown:
            draw_text_aligned(canvas,
                              1,
                              kDisplayWidth - 1,
                              kFooterY + 1,
                              footer_text.data(),
                              TextAlign::Center,
                              PixelMode::Set);
            break;
        case FooterMode::Progress: {
            constexpr int x = 2;
            constexpr int y = kFooterY + 1;
            constexpr int width = kDisplayWidth - 4;
            constexpr int height = 5;
            canvas.frame(x, y, width, height, PixelMode::Set);
            const int fill = ((width - 2) * progress) / 100;
            canvas.fill_rect(x + 1, y + 1, fill, height - 2, PixelMode::Set);
            break;
        }
        case FooterMode::ProgressWithText: {
            constexpr int x = 2;
            constexpr int y = kFooterY + 1;
            constexpr int width = 83;
            constexpr int height = 5;
            canvas.frame(x, y, width, height, PixelMode::Set);
            const int fill = ((width - 2) * progress) / 100;
            canvas.fill_rect(x + 1, y + 1, fill, height - 2, PixelMode::Set);
            draw_text_aligned(canvas,
                              88,
                              kDisplayWidth,
                              kFooterY + 1,
                              footer_text.data(),
                              TextAlign::Center,
                              PixelMode::Set);
            break;
        }
    }
}

}  // namespace vault::ui::detail
