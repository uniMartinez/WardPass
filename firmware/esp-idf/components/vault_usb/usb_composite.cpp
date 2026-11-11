/**
 * @file usb_composite.cpp
 * @brief Transporte compuesto USB CDC/HID del producto.
 * @details Mantiene por separado el canal binario CDC y la emision de teclas
 * HID, junto con el estado de conexion y cancelacion.
 */
#include "vault/usb/usb_composite.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "class/hid/hid_device.h"
#include "freertos/task.h"
#include "tinyusb.h"
#include "tinyusb_cdc_acm.h"
#include "tinyusb_default_config.h"

namespace {

vault::usb::UsbComposite* g_usb = nullptr;

constexpr std::uint8_t kInterfaceCdc = 0;
constexpr std::uint8_t kInterfaceCdcData = 1;
constexpr std::uint8_t kInterfaceHid = 2;
constexpr std::uint8_t kInterfaceCount = 3;
constexpr std::uint16_t kConfigurationDescriptorSize =
    TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN + TUD_HID_DESC_LEN;

const std::uint8_t kHidReportDescriptor[] = {
    TUD_HID_REPORT_DESC_KEYBOARD()
};

char kLanguageDescriptor[] = {0x09, 0x04};

const char* kStringDescriptors[] = {
    kLanguageDescriptor,
    "Gestor local",
    "Gestor de contrasenas",
    "GCV-ZERO-FPM10A",
    "Diagnostico",
    "Teclado seguro",
};

const std::uint8_t kConfigurationDescriptor[] = {
    TUD_CONFIG_DESCRIPTOR(1,
                          kInterfaceCount,
                          0,
                          kConfigurationDescriptorSize,
                          TUSB_DESC_CONFIG_ATT_REMOTE_WAKEUP,
                          100),
    TUD_CDC_DESCRIPTOR(kInterfaceCdc, 4, 0x81, 8, 0x02, 0x82, 64),
    TUD_HID_DESCRIPTOR(kInterfaceHid,
                       5,
                       HID_ITF_PROTOCOL_KEYBOARD,
                       sizeof(kHidReportDescriptor),
                       0x83,
                       16,
                       10),
};

}  // namespace

extern "C" const std::uint8_t* tud_hid_descriptor_report_cb(std::uint8_t instance) {
    static_cast<void>(instance);
    return kHidReportDescriptor;
}

extern "C" std::uint16_t tud_hid_get_report_cb(std::uint8_t instance,
                                               std::uint8_t report_id,
                                               hid_report_type_t report_type,
                                               std::uint8_t* buffer,
                                               std::uint16_t requested_length) {
    static_cast<void>(instance);
    static_cast<void>(report_id);
    static_cast<void>(report_type);
    static_cast<void>(buffer);
    static_cast<void>(requested_length);
    return 0;
}

extern "C" void tud_hid_set_report_cb(std::uint8_t instance,
                                      std::uint8_t report_id,
                                      hid_report_type_t report_type,
                                      const std::uint8_t* buffer,
                                      std::uint16_t size) {
    static_cast<void>(instance);
    static_cast<void>(report_id);
    static_cast<void>(report_type);
    static_cast<void>(buffer);
    static_cast<void>(size);
}

extern "C" void tud_hid_report_complete_cb(std::uint8_t instance,
                                           const std::uint8_t* report,
                                           std::uint16_t size) {
    if (g_usb != nullptr && instance == 0) {
        g_usb->notify_hid_report_result(
            report != nullptr && size == sizeof(hid_keyboard_report_t));
    }
}

extern "C" void tud_hid_report_failed_cb(std::uint8_t instance,
                                         hid_report_type_t report_type,
                                         const std::uint8_t* report,
                                         std::uint16_t size) {
    static_cast<void>(report);
    static_cast<void>(size);
    if (g_usb != nullptr && instance == 0 && report_type == HID_REPORT_TYPE_INPUT) {
        g_usb->notify_hid_report_result(false);
    }
}

void vault_usb_event(tinyusb_event_t* event, void* context) {
    auto* usb = static_cast<vault::usb::UsbComposite*>(context);
    if (usb != nullptr && event != nullptr &&
        event->id == TINYUSB_EVENT_DETACHED) {
        usb->notify_disconnect();
    }
}

extern "C" void vault_cdc_rx_callback(int interface_number, cdcacm_event_t* event) {
    static_cast<void>(event);
    if (g_usb == nullptr) {
        return;
    }
    std::array<std::uint8_t, 512> data{};
    std::size_t size = 0;
    if (tinyusb_cdcacm_read(
                            static_cast<tinyusb_cdcacm_itf_t>(interface_number),
                            data.data(),
                            data.size(),
                            &size) == ESP_OK &&
        size != 0) {
        g_usb->notify_cdc_data(data.data(), size);
    }
}

namespace vault::usb {

esp_err_t UsbComposite::initialize() {
    if (g_usb != nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    cdc_queue_ = xQueueCreate(8, sizeof(CdcChunk));
    if (cdc_queue_ == nullptr) {
        return ESP_ERR_NO_MEM;
    }
    g_usb = this;

    tinyusb_config_t config = TINYUSB_DEFAULT_CONFIG();
    config.descriptor.device = nullptr;
    config.descriptor.full_speed_config = kConfigurationDescriptor;
    config.descriptor.string = kStringDescriptors;
    config.descriptor.string_count =
        sizeof(kStringDescriptors) / sizeof(kStringDescriptors[0]);
    config.event_cb = vault_usb_event;
    config.event_arg = this;
#if TUD_OPT_HIGH_SPEED
    config.descriptor.high_speed_config = kConfigurationDescriptor;
#endif
    esp_err_t result = tinyusb_driver_install(&config);
    if (result != ESP_OK) {
        g_usb = nullptr;
        vQueueDelete(cdc_queue_);
        cdc_queue_ = nullptr;
        return result;
    }

    tinyusb_config_cdcacm_t cdc_config{};
    cdc_config.cdc_port = TINYUSB_CDC_ACM_0;
    cdc_config.callback_rx = vault_cdc_rx_callback;
    return tinyusb_cdcacm_init(&cdc_config);
}

void UsbComposite::set_keyboard_layout(const KeyboardLayout layout) {
    layout_ = layout;
}

KeyboardLayout UsbComposite::keyboard_layout() const {
    return layout_;
}

void UsbComposite::set_disconnect_callback(const DisconnectCallback callback,
                                           void* context) {
    disconnect_callback_ = callback;
    disconnect_context_ = context;
}

bool UsbComposite::connected() const {
    return tud_mounted();
}

esp_err_t UsbComposite::type_credentials(const char* username,
                                         const char* password,
                                         const bool session_active,
                                         const bool locally_confirmed) {
    if (!session_active || !locally_confirmed) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!text_supported(username) || !text_supported(password)) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    esp_err_t result = type_text(username);
    if (result == ESP_OK) {
        result = send_character('\t');
    }
    if (result == ESP_OK) {
        result = type_text(password);
    }
    return result;
}

esp_err_t UsbComposite::type_secret(const char* text,
                                    const bool session_active,
                                    const bool locally_confirmed) {
    if (!session_active || !locally_confirmed) {
        return ESP_ERR_INVALID_STATE;
    }
    return type_text(text);
}

esp_err_t UsbComposite::type_text(const char* text) {
    if (text == nullptr || !connected() || !text_supported(text)) {
        return ESP_ERR_INVALID_ARG;
    }
    while (*text != '\0') {
        const esp_err_t result = send_character(*text++);
        if (result != ESP_OK) {
            return result;
        }
    }
    return ESP_OK;
}

esp_err_t UsbComposite::cdc_receive(std::uint8_t* output,
                                    const std::size_t output_capacity,
                                    std::size_t& output_size,
                                    const std::uint32_t timeout_ms) {
    output_size = 0;
    if (output == nullptr || cdc_queue_ == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    CdcChunk chunk{};
    if (xQueueReceive(cdc_queue_, &chunk, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    if (chunk.size > output_capacity) {
        return ESP_ERR_INVALID_SIZE;
    }
    std::memcpy(output, chunk.data, chunk.size);
    output_size = chunk.size;
    return ESP_OK;
}

esp_err_t UsbComposite::cdc_send(const std::uint8_t* data,
                                 const std::size_t size) {
    if ((data == nullptr && size != 0) || !connected()) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t result = tinyusb_cdcacm_write_queue(TINYUSB_CDC_ACM_0, data, size);
    if (result == ESP_OK) {
        result = tinyusb_cdcacm_write_flush(TINYUSB_CDC_ACM_0, 100);
    }
    return result;
}

void UsbComposite::notify_disconnect() {
    hid_transfer_.store(HidTransfer::Failed, std::memory_order_release);
    if (disconnect_callback_ != nullptr) {
        disconnect_callback_(disconnect_context_);
    }
}

void UsbComposite::notify_hid_report_result(const bool success) {
    HidTransfer expected = HidTransfer::Pending;
    static_cast<void>(hid_transfer_.compare_exchange_strong(
        expected, success ? HidTransfer::Completed : HidTransfer::Failed,
        std::memory_order_release, std::memory_order_relaxed));
}

void UsbComposite::notify_cdc_data(const std::uint8_t* data,
                                   const std::size_t size) {
    if (data == nullptr || size == 0 || cdc_queue_ == nullptr) {
        return;
    }
    CdcChunk chunk{};
    chunk.size = static_cast<std::uint16_t>(
        std::min(size, sizeof(chunk.data)));
    std::memcpy(chunk.data, data, chunk.size);
    static_cast<void>(xQueueSend(cdc_queue_, &chunk, 0));
}

bool UsbComposite::text_supported(const char* text) const {
    return vault::usb::text_supported(layout_, text);
}

esp_err_t UsbComposite::send_character(const char character) {
    const vault::usb::KeyStroke stroke = key_for(layout_, character);
    if (!stroke.valid) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    std::uint8_t keys[6]{stroke.keycode, 0, 0, 0, 0, 0};
    esp_err_t result = send_keyboard_report(stroke.modifier, keys);
    if (result == ESP_OK) {
        result = send_keyboard_report(0, nullptr);
    }
    if (result != ESP_OK) {
        // Solo se reintenta liberar teclas, con otro plazo acotado. No se
        // repite el caracter ni el texto y se conserva el error original.
        static_cast<void>(send_keyboard_report(0, nullptr));
    }
    return result;
}

esp_err_t UsbComposite::send_keyboard_report(const std::uint8_t modifier,
                                             const std::uint8_t* keys) {
    const TickType_t start = xTaskGetTickCount();
    const TickType_t timeout = std::max<TickType_t>(1, pdMS_TO_TICKS(500));
    const auto expired = [start, timeout]() {
        // Resta sin signo para admitir el desbordamiento del contador.
        return static_cast<TickType_t>(xTaskGetTickCount() - start) >= timeout;
    };
    while (true) {
        if (!connected() || tud_suspended()) {
            return ESP_ERR_INVALID_STATE;
        }
        if (hid_transfer_.load(std::memory_order_acquire) != HidTransfer::Pending &&
            tud_hid_ready()) {
            break;
        }
        if (expired()) {
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(1);
    }
    hid_transfer_.store(HidTransfer::Pending, std::memory_order_release);
    if (!tud_hid_keyboard_report(0, modifier, keys)) {
        hid_transfer_.store(HidTransfer::Failed, std::memory_order_release);
        return ESP_FAIL;
    }
    while (true) {
        if (!connected() || tud_suspended()) {
            return ESP_ERR_INVALID_STATE;
        }
        const HidTransfer state = hid_transfer_.load(std::memory_order_acquire);
        if (state == HidTransfer::Completed) {
            return ESP_OK;
        }
        if (state == HidTransfer::Failed) {
            return ESP_FAIL;
        }
        if (expired()) {
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(1);
    }
}

}  // namespace vault::usb
