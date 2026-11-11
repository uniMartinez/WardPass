/**
 * @file frame.hpp
 * @brief Modelo de vista efimero para una pantalla de 128 por 32 pixeles.
 * @ingroup user_interface
 */
#pragma once

#include <cstdint>

namespace vault::ui {

/** @brief Contenido reservado para la franja inferior de la pantalla. */
enum class FooterMode : std::uint8_t {
    None,
    Text,
    Progress,
    ProgressWithText,
    Countdown,
};

/** @brief Iconos incorporados que puede dibujar Renderer. */
enum class IconKind : std::uint8_t {
    None,
    Fingerprint,
    Lock,
    Warning,
    Check,
    Usb,
    Spinner,
};

/** @brief Alineacion horizontal del texto del cuerpo. */
enum class TextAlign : std::uint8_t {
    Left,
    Center,
    Right,
};

/**
 * @brief Modelo efimero de una pantalla completa.
 *
 * Los punteros de texto pertenecen al llamador y solo son validos durante la
 * llamada sincrona a Display::render_frame(). UiFrame no conserva pixeles.
 */
struct UiFrame {
    const char* header{""};
    const char* line1{""};
    const char* line2{""};
    const char* footer_text{""};
    std::int8_t selected_line{-1};
    FooterMode footer_mode{FooterMode::Text};
    IconKind header_icon{IconKind::None};
    IconKind left_icon{IconKind::None};
    TextAlign body_alignment{TextAlign::Center};
    std::uint8_t progress{0};
    std::uint8_t animation_phase{0};
};

}  // namespace vault::ui
