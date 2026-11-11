/**
 * @file usb_composite.hpp
 * @brief Dispositivo USB compuesto HID y CDC con autorizacion local.
 * @ingroup hardware
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

#include "vault/usb/keyboard_map.hpp"

namespace vault::usb {

using DisconnectCallback = void (*)(void* context);

/**
 * @brief Expone teclado HID y transporte CDC sobre un dispositivo TinyUSB.
 *
 * Las funciones de escritura HID exigen que el llamador indique una sesion
 * activa y una confirmacion local para la operacion concreta.
 */
class UsbComposite final {
public:
    /** @return `ESP_OK` si TinyUSB y la cola CDC quedan inicializados. */
    [[nodiscard]] esp_err_t initialize();
    void set_keyboard_layout(KeyboardLayout layout);
    [[nodiscard]] KeyboardLayout keyboard_layout() const;
    void set_disconnect_callback(DisconnectCallback callback, void* context);

    [[nodiscard]] bool connected() const;
    /**
     * @brief Escribe usuario, tabulador y contrasena mediante HID.
     * @param username Usuario en texto ASCII compatible con la distribucion.
     * @param password Contrasena que se debe escribir.
     * @param session_active Estado de la sesion local.
     * @param locally_confirmed Confirmacion local de esta operacion.
     * @return `ESP_OK` si ambos textos se envian por completo.
     */
    [[nodiscard]] esp_err_t type_credentials(const char* username,
                                             const char* password,
                                             bool session_active,
                                             bool locally_confirmed);
    /**
     * @brief Escribe un secreto por HID despues de comprobar autorizacion.
     * @param text Texto que se debe escribir.
     * @param session_active Estado de la sesion local.
     * @param locally_confirmed Confirmacion local de esta operacion.
     * @return `ESP_OK` si el texto es compatible y se envia por completo.
     */
    [[nodiscard]] esp_err_t type_secret(const char* text,
                                        bool session_active,
                                        bool locally_confirmed);

    [[nodiscard]] esp_err_t cdc_receive(std::uint8_t* output,
                                        std::size_t output_capacity,
                                        std::size_t& output_size,
                                        std::uint32_t timeout_ms);
    [[nodiscard]] esp_err_t cdc_send(const std::uint8_t* data,
                                     std::size_t size);

    /** @name Adaptadores para callbacks C de TinyUSB
     * @{ */
    void notify_disconnect();
    /** @brief Registra el resultado del informe HID pendiente desde TinyUSB. */
    void notify_hid_report_result(bool success);
    void notify_cdc_data(const std::uint8_t* data, std::size_t size);
    /** @} */

private:
    struct CdcChunk {
        std::uint16_t size{};
        std::uint8_t data[512]{};
    };

    [[nodiscard]] bool text_supported(const char* text) const;
    [[nodiscard]] esp_err_t type_text(const char* text);
    [[nodiscard]] esp_err_t send_character(char character);
    [[nodiscard]] esp_err_t send_keyboard_report(std::uint8_t modifier,
                                                 const std::uint8_t* keys);

    enum class HidTransfer : std::uint32_t { Idle, Pending, Completed, Failed };
    // Un informe pendiente conserva su estado incluso tras un timeout. No se
    // reutiliza el canal hasta recibir su callback o la desconexion USB.
    std::atomic<HidTransfer> hid_transfer_{HidTransfer::Idle};

    QueueHandle_t cdc_queue_{nullptr};
    KeyboardLayout layout_{KeyboardLayout::UnitedStates};
    DisconnectCallback disconnect_callback_{nullptr};
    void* disconnect_context_{nullptr};
};

}  // namespace vault::usb
