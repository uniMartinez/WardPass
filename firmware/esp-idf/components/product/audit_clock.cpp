#include "vault/product/audit_clock.hpp"
#include "vault/product/quick_account_date.hpp"
#include "driver/i2c_master.h"
#include "vault/board/pins.hpp"

namespace vault::product {
bool read_audit_clock(vault::audit::WallTime& out) {
    i2c_master_bus_handle_t bus = nullptr;
    if (i2c_master_get_bus_handle(
        static_cast<i2c_port_num_t>(vault::board::kOledBusPort), &bus) != ESP_OK) return false;
    i2c_device_config_t config{};
    config.dev_addr_length = I2C_ADDR_BIT_LEN_7;
    config.device_address = 0x51;
    config.scl_speed_hz = 100'000;
    i2c_master_dev_handle_t rtc = nullptr;
    if (i2c_master_bus_add_device(bus, &config, &rtc) != ESP_OK) return false;
    std::array<std::uint8_t, 9> raw{};
    const std::uint8_t start = 0;
    const auto result = i2c_master_transmit_receive(rtc, &start, 1, raw.data(), raw.size(), 100);
    const auto cleanup = i2c_master_bus_rm_device(rtc);
    quick_account::Date date{};
    // Convencion del ajuste ya implementado: C=0 representa 2000..2099.
    if (result != ESP_OK || cleanup != ESP_OK || (raw[7] & 0x80) != 0 ||
        !quick_account::decode_date(raw, date)) return false;
    out = {static_cast<std::uint16_t>(2000 + date.year), date.month, date.day,
           static_cast<std::uint8_t>(quick_account::from_bcd(raw[4] & 0x3f)),
           static_cast<std::uint8_t>(quick_account::from_bcd(raw[3] & 0x7f)),
           static_cast<std::uint8_t>(quick_account::from_bcd(raw[2] & 0x7f))};
    return true;
}
} // namespace vault::product
