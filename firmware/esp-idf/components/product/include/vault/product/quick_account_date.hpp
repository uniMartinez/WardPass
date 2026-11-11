#pragma once

#include <array>
#include <cstdint>

#include "esp_err.h"

namespace vault::product::quick_account {

struct Date {
    std::uint8_t day{};
    std::uint8_t month{};
    std::uint8_t year{}; // Dos digitos del PCF8563, sin suponer siglo.
};

constexpr int from_bcd(const std::uint8_t value) {
    return (value & 0x0F) <= 9 && (value >> 4) <= 9
               ? (value >> 4) * 10 + (value & 0x0F) : -1;
}

// Adaptado del decodificador existente del banco rtc_pcf8563. La lectura
// incluye control para rechazar reloj detenido/modo de prueba y tambien VL.
constexpr bool decode_date(const std::array<std::uint8_t, 9>& raw, Date& out) {
    if ((raw[0] & 0xA8) != 0 || (raw[2] & 0x80) != 0) return false;
    const int seconds = from_bcd(raw[2] & 0x7F);
    const int minutes = from_bcd(raw[3] & 0x7F);
    const int hours = from_bcd(raw[4] & 0x3F);
    const int day = from_bcd(raw[5] & 0x3F);
    const int month = from_bcd(raw[7] & 0x1F);
    const int year = from_bcd(raw[8]);
    if (seconds < 0 || seconds > 59 || minutes < 0 || minutes > 59 ||
        hours < 0 || hours > 23 || day < 1 || (raw[6] & 0x07) > 6 ||
        month < 1 || month > 12 || year < 0) return false;
    constexpr std::array<int, 12> days{31,28,31,30,31,30,31,31,30,31,30,31};
    // La regla del chip para su ano de dos digitos considera bisiesto YY%4=0.
    const int maximum = days[month - 1] + (month == 2 && year % 4 == 0 ? 1 : 0);
    if (day > maximum) return false;
    out = {static_cast<std::uint8_t>(day), static_cast<std::uint8_t>(month),
           static_cast<std::uint8_t>(year)};
    return true;
}

/** @brief Lee el calendario del RTC usando el bus OLED ya inicializado.
 * @details No ajusta fecha/hora ni modifica alarmas, VL, COT o INT.
 */
[[nodiscard]] esp_err_t read_date(Date& out);

} // namespace vault::product::quick_account
