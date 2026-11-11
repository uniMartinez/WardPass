#include "vault/ui/renderer.hpp"

#include "ui_internal.hpp"

namespace vault::ui {

void Renderer::render(const UiFrame& frame) {
    canvas_.clear();
    detail::draw_header(canvas_, frame.header, frame.header_icon, frame.animation_phase);

    canvas_.horizontal_line(0,
                            detail::kFirstSeparatorY,
                            kDisplayWidth,
                            PixelMode::Set);
    canvas_.horizontal_line(0,
                            detail::kSecondSeparatorY,
                            kDisplayWidth,
                            PixelMode::Set);
    canvas_.horizontal_line(0,
                            detail::kFooterSeparatorY,
                            kDisplayWidth,
                            PixelMode::Set);

    const int content_left = frame.left_icon == IconKind::None ? 3 : 17;
    detail::draw_content_line(canvas_,
                              detail::kFirstLineY,
                              frame.line1,
                              frame.selected_line == 0,
                              content_left,
                              frame.body_alignment);
    detail::draw_content_line(canvas_,
                              detail::kSecondLineY,
                              frame.line2,
                              frame.selected_line == 1,
                              content_left,
                              frame.body_alignment);

    if (frame.left_icon != IconKind::None) {
        detail::draw_icon(canvas_,
                          frame.left_icon,
                          2,
                          10,
                          frame.animation_phase,
                          PixelMode::Clear);
    }
    detail::draw_footer(canvas_, frame);
}

void Renderer::clear_sensitive() {
    canvas_.clear(PixelMode::Clear);
}

}  // namespace vault::ui
