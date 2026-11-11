/**
 * @file pins.hpp
 * @brief Mapa GPIO de la variante Waveshare ESP32-S3-Zero.
 * @ingroup hardware
 */
#pragma once

#include <array>
#include <cstddef>

#include "driver/gpio.h"

namespace vault::board {

// Mapa eléctrico de la variante Waveshare ESP32-S3-Zero, SKU 25081. El mapa
// corresponde al cableado solicitado el 2026-10-15 y asigna el FPM10A a
// UART1 sobre los pads TX/RX. GPIO0, GPIO3, GPIO45 y GPIO46 se reservan por sus funciones de
// arranque. GPIO33 a GPIO37 no están expuestos por la placa. GPIO21 controla
// el WS2812 integrado y queda fuera del LED RGB externo de estado.
inline constexpr char kBoardName[] = "Waveshare ESP32-S3-Zero";
inline constexpr char kBoardSku[] = "25081";

inline constexpr gpio_num_t kEncoderA = GPIO_NUM_1;       // CLK
inline constexpr gpio_num_t kEncoderB = GPIO_NUM_2;       // DT
inline constexpr gpio_num_t kEncoderButton = GPIO_NUM_4;  // SW

inline constexpr gpio_num_t kOledScl = GPIO_NUM_6;
inline constexpr gpio_num_t kOledSda = GPIO_NUM_5;

// OLED y RTC comparten las mismas lineas de I2C0. Las senales del RTC
// COT e INT son salidas del modulo y se reciben como entradas en el ESP32.
inline constexpr gpio_num_t kRtcSda = kOledSda;
inline constexpr gpio_num_t kRtcScl = kOledScl;
inline constexpr gpio_num_t kRtcCot = GPIO_NUM_18;
inline constexpr gpio_num_t kRtcInt = GPIO_NUM_17;

inline constexpr gpio_num_t kEepromSda = GPIO_NUM_10;
inline constexpr gpio_num_t kEepromScl = GPIO_NUM_11;
inline constexpr gpio_num_t kEepromPrimaryWp = GPIO_NUM_12;
inline constexpr gpio_num_t kEepromBackupWp = GPIO_NUM_9;

inline constexpr gpio_num_t kLedRed = GPIO_NUM_8;
inline constexpr gpio_num_t kLedGreen = GPIO_NUM_7;
inline constexpr gpio_num_t kLedBlue = GPIO_NUM_13;

inline constexpr gpio_num_t kSdMiso = GPIO_NUM_42;
inline constexpr gpio_num_t kSdMosi = GPIO_NUM_41;
inline constexpr gpio_num_t kSdSclk = GPIO_NUM_40;
inline constexpr gpio_num_t kSdCs = GPIO_NUM_39;

inline constexpr gpio_num_t kUsbDm = GPIO_NUM_19;
inline constexpr gpio_num_t kUsbDp = GPIO_NUM_20;
inline constexpr gpio_num_t kOnboardWs2812 = GPIO_NUM_21;

inline constexpr gpio_num_t kFingerprintUartTx = GPIO_NUM_43;
inline constexpr gpio_num_t kFingerprintUartRx = GPIO_NUM_44;

inline constexpr int kOledBusPort = 0;
inline constexpr int kRtcBusPort = kOledBusPort;
inline constexpr int kEepromBusPort = 1;
inline constexpr int kFingerprintUartPort = 1;

static_assert(kFingerprintUartTx != kFingerprintUartRx);
static_assert(kFingerprintUartTx != kUsbDm &&
              kFingerprintUartTx != kUsbDp &&
              kFingerprintUartRx != kUsbDm &&
              kFingerprintUartRx != kUsbDp);

namespace detail {
// Cada linea aparece una vez. SDA/SCL compartidas por OLED y RTC son
// intencionales; las aliases RTC se comprueban por separado debajo.
constexpr bool unique_product_pins() {
    constexpr std::array<gpio_num_t, 23> pins{
        kEncoderA, kEncoderB, kEncoderButton,
        kOledSda, kOledScl, kRtcCot, kRtcInt,
        kEepromSda, kEepromScl, kEepromPrimaryWp, kEepromBackupWp,
        kLedRed, kLedGreen, kLedBlue,
        kSdMiso, kSdMosi, kSdSclk, kSdCs,
        kUsbDm, kUsbDp, kOnboardWs2812,
        kFingerprintUartTx, kFingerprintUartRx};
    for (std::size_t first = 0; first < pins.size(); ++first) {
        for (std::size_t second = first + 1; second < pins.size(); ++second) {
            if (pins[first] == pins[second]) return false;
        }
    }
    return true;
}
}  // namespace detail

static_assert(detail::unique_product_pins(), "Conflicto en el mapa GPIO del producto");
static_assert(kRtcSda == kOledSda && kRtcScl == kOledScl &&
              kRtcBusPort == kOledBusPort);

}  // namespace vault::board
