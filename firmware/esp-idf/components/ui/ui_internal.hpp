/**
 * @file ui_internal.hpp
 * @brief Primitivas internas de texto, iconos y composicion de pantalla.
 * @ingroup user_interface
 */
#pragma once

#include <array>

#include "vault/ui/renderer.hpp"

namespace vault::ui::detail {

inline constexpr int kHeaderY = 0;
inline constexpr int kHeaderHeight = 8;
inline constexpr int kFirstSeparatorY = 8;
inline constexpr int kFirstLineY = 9;
inline constexpr int kContentLineHeight = 7;
inline constexpr int kSecondSeparatorY = 16;
inline constexpr int kSecondLineY = 17;
inline constexpr int kFooterSeparatorY = 24;
inline constexpr int kFooterY = 25;
inline constexpr int kFooterHeight = 7;
inline constexpr int kGlyphWidth = 5;
inline constexpr int kGlyphHeight = 7;
inline constexpr int kGlyphAdvance = 6;

using Glyph = std::array<std::uint8_t, kGlyphHeight>;

[[nodiscard]] Glyph glyph_for(char character);
[[nodiscard]] int text_width(const char* text);
void draw_text(Canvas& canvas,
               int x,
               int y,
               const char* text,
               PixelMode mode,
               int right_limit = kDisplayWidth);
void draw_text_aligned(Canvas& canvas,
                       int left,
                       int right,
                       int y,
                       const char* text,
                       TextAlign alignment,
                       PixelMode mode);
void draw_icon(Canvas& canvas,
               IconKind icon,
               int x,
               int y,
               std::uint8_t phase,
               PixelMode mode);
void draw_header(Canvas& canvas,
                 const char* text,
                 IconKind icon,
                 std::uint8_t phase);
void draw_content_line(Canvas& canvas,
                       int y,
                       const char* text,
                       bool selected,
                       int content_left,
                       TextAlign alignment);
void draw_footer(Canvas& canvas, const UiFrame& frame);

}  // namespace vault::ui::detail
