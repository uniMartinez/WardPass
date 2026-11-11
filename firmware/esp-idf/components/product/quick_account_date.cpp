#include "vault/product/quick_account_date.hpp"

#include "driver/i2c_master.h"
#include "vault/board/pins.hpp"

namespace vault::product::quick_account {

esp_err_t read_date(Date& out) {
    out = {};
    i2c_master_bus_handle_t bus = nullptr;
    esp_err_t result = i2c_master_get_bus_handle(
        static_cast<i2c_port_num_t>(vault::board::kOledBusPort), &bus);
    if (result != ESP_OK) return result;
    i2c_device_config_t config{};
    config.dev_addr_length = I2C_ADDR_BIT_LEN_7;
    config.device_address = 0x51;
    config.scl_speed_hz = 100'000;
    i2c_master_dev_handle_t rtc = nullptr;
    result = i2c_master_bus_add_device(bus, &config, &rtc);
    if (result != ESP_OK) return result;

    const std::uint8_t first_register = 0;
    std::array<std::uint8_t, 9> registers{};
    result = i2c_master_transmit_receive(rtc, &first_register, 1,
                                        registers.data(), registers.size(), 100);
    const esp_err_t cleanup = i2c_master_bus_rm_device(rtc);
    if (result != ESP_OK) return result;
    if (cleanup != ESP_OK) return cleanup;
    return decode_date(registers, out) ? ESP_OK : ESP_ERR_INVALID_STATE;
}

} // namespace vault::product::quick_account
