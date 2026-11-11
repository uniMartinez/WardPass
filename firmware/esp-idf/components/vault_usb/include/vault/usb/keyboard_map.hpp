/**
 * @file keyboard_map.hpp
 * @brief Conversion de texto ASCII a pulsaciones USB HID por distribucion.
 * @ingroup hardware
 */
#pragma once

#include <cstdint>

namespace vault::usb {

/** @brief Distribuciones de teclado USB HID admitidas. */
enum class KeyboardLayout : std::uint8_t {
    UnitedStates = 0,
    LatinAmericanSpanish = 1,
};

/** @brief Modificador y codigo HID que representan un caracter. */
struct KeyStroke {
    std::uint8_t modifier{};
    std::uint8_t keycode{};
    bool valid{false};
};

/**
 * @brief Traduce un caracter ASCII a una pulsacion HID.
 * @param layout Distribucion seleccionada por el usuario.
 * @param character Caracter que se debe escribir.
 * @return Pulsacion con `valid == false` si no existe una representacion.
 */
[[nodiscard]] KeyStroke key_for(KeyboardLayout layout, char character);

/** @return `true` si todos los caracteres tienen representacion en `layout`. */
[[nodiscard]] bool text_supported(KeyboardLayout layout, const char* text);

}  // namespace vault::usb
