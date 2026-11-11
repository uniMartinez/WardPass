#include "vault/product/rtc_lockout_timer.hpp"
#include <array>
#include "driver/i2c_master.h"
#include "vault/board/pins.hpp"

namespace vault::product {
namespace {
// El bus OLED ya existe. Cada operacion usa un handle temporal como audit_clock.
class Device {
public:
    ~Device() { if (handle != nullptr) static_cast<void>(i2c_master_bus_rm_device(handle)); }
    esp_err_t close() {
        const auto result = i2c_master_bus_rm_device(handle);
        handle = nullptr;
        return result;
    }
    esp_err_t open() {
        i2c_master_bus_handle_t bus = nullptr;
        auto result = i2c_master_get_bus_handle(
            static_cast<i2c_port_num_t>(vault::board::kOledBusPort), &bus);
        if (result != ESP_OK) return result;
        i2c_device_config_t config{};
        config.dev_addr_length = I2C_ADDR_BIT_LEN_7;
        config.device_address = 0x51;
        config.scl_speed_hz = 100'000;
        return i2c_master_bus_add_device(bus, &config, &handle);
    }
    esp_err_t read(std::uint8_t reg, std::uint8_t* out, std::size_t size) {
        return i2c_master_transmit_receive(handle, &reg, 1, out, size, 100);
    }
    esp_err_t write(std::uint8_t reg, std::uint8_t value) {
        const std::uint8_t bytes[]{reg, value};
        return i2c_master_transmit(handle, bytes, sizeof(bytes), 100);
    }
    i2c_master_dev_handle_t handle{nullptr};
};
bool config_for(std::uint32_t duration, std::uint8_t& control, std::uint8_t& count) {
    if (duration == 30'000) { control = 0x82; count = 30; return true; }
    if (duration == 900'000) { control = 0x83; count = 15; return true; }
    return false;
}
esp_err_t healthy(Device& device) {
    std::array<std::uint8_t, 3> state{};
    const auto result = device.read(0, state.data(), state.size());
    if (result != ESP_OK) return result;
    // STOP, TEST1, TESTC o VL invalidan la continuidad, no se exige un calendario BCD.
    return ((state[0] & 0xA8) == 0 && (state[2] & 0x80) == 0)
               ? ESP_OK : ESP_ERR_INVALID_STATE;
}
}

esp_err_t RtcLockoutTimer::start(std::uint32_t duration_ms) {
    std::uint8_t control{}, count{};
    if (!config_for(duration_ms, control, count)) return ESP_ERR_INVALID_ARG;
    Device device;
    auto result = device.open();
    if (result == ESP_OK) result = healthy(device);
    // Deshabilitar antes de cambiar el contador. AF se escribe a 1 para preservarlo.
    if (result == ESP_OK) result = device.write(0x0E, 0x03);
    std::uint8_t status{};
    if (result == ESP_OK) result = device.read(0x01, &status, 1);
    if (result == ESP_OK) result = device.write(0x01, (status & 0x12) | 0x08);
    if (result == ESP_OK) result = device.write(0x0F, count);
    if (result == ESP_OK) result = device.write(0x0E, control);
    std::uint32_t remaining{};
    // Verifica TE, modo y lectura estable. No reprograma en resume().
    if (result == ESP_OK) result = device.close();
    if (result == ESP_OK) result = resume(duration_ms, remaining);
    return result;
}

esp_err_t RtcLockoutTimer::resume(std::uint32_t duration_ms, std::uint32_t& remaining_ms) {
    remaining_ms = 0;
    std::uint8_t expected{}, maximum{};
    if (!config_for(duration_ms, expected, maximum)) return ESP_ERR_INVALID_ARG;
    Device device;
    auto result = device.open();
    if (result == ESP_OK) result = healthy(device);
    if (result != ESP_OK) return result;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        std::array<std::uint8_t, 2> first{}, second{};
        std::uint8_t status{};
        result = device.read(0x0E, first.data(), first.size());
        if (result == ESP_OK) result = device.read(0x0E, second.data(), second.size());
        if (result == ESP_OK) result = device.read(0x01, &status, 1);
        if (result != ESP_OK) return result;
        if ((first[0] & 0x83) != expected || (second[0] & 0x83) != expected ||
            (status & 0x01) != 0 || first[1] > maximum || second[1] > maximum)
            return ESP_ERR_INVALID_STATE;
        if ((status & 0x04) != 0) return ESP_OK; // TF pegajoso: vencio aunque recargue.
        if (first != second) continue;
        if (second[1] == 0) return ESP_ERR_INVALID_STATE;
        const auto unit = duration_ms == 30'000 ? 1000U : 60'000U;
        remaining_ms = static_cast<std::uint32_t>(second[1]) * unit;
        return ESP_OK;
    }
    return ESP_ERR_INVALID_STATE;
}

esp_err_t RtcLockoutTimer::clear() {
    Device device;
    auto result = device.open();
    if (result == ESP_OK) result = device.write(0x0E, 0x03);
    std::uint8_t status{};
    if (result == ESP_OK) result = device.read(0x01, &status, 1);
    if (result == ESP_OK) result = device.write(0x01, (status & 0x12) | 0x08);
    return result;
}
} // namespace vault::product
