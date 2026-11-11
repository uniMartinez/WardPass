/********************************************************
 * Module name: Replicated 24LC512 storage driver
 *
 * Module description:
 * Controls two I2C EEPROM devices with independent write-protect pins.
 * Splits writes at 128-byte page boundaries and polls for write completion.
 ********************************************************/

/**
 * @file eeprom24lc512.cpp
 * @brief Acceso I2C paginado y proteccion WP de las dos EEPROM.
 */
#include "vault/storage/eeprom24lc512.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "driver/gpio.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "vault/board/pins.hpp"
#include "vault/storage/eeprom_geometry.hpp"
#include "vault/testing/fault_injection.hpp"

namespace vault::storage {
namespace {

constexpr std::uint32_t kBusFrequencyHz = 100'000;
constexpr int kTransactionTimeoutMs = 100;
constexpr std::int64_t kAckPollingTimeoutUs = 10'000;
constexpr std::uint32_t kWriteCycleDelayUs = 6'000;
constexpr std::size_t kMaxWriteChunkSize = 64;

gpio_num_t wp_pin(const EepromCopy copy) {
    return copy == EepromCopy::Primary ? vault::board::kEepromPrimaryWp
                                       : vault::board::kEepromBackupWp;
}

}  // namespace

Eeprom24lc512Pair::~Eeprom24lc512Pair() {
    protect_all();
    for (auto& device : devices_) {
        if (device != nullptr) {
            i2c_master_bus_rm_device(device);
            device = nullptr;
        }
    }
    if (bus_ != nullptr) {
        i2c_del_master_bus(bus_);
        bus_ = nullptr;
    }
}

/**
 * @details Configura primero WP en estado protegido, crea el bus y registra las
 * direcciones 0x50 y 0x51 antes de detectar la presencia de cada dispositivo.
 */
esp_err_t Eeprom24lc512Pair::initialize() {
    gpio_config_t wp_config{};
    wp_config.pin_bit_mask = (1ULL << vault::board::kEepromPrimaryWp) |
                             (1ULL << vault::board::kEepromBackupWp);
    wp_config.mode = GPIO_MODE_INPUT;
    wp_config.pull_up_en = GPIO_PULLUP_ENABLE;
    wp_config.pull_down_en = GPIO_PULLDOWN_DISABLE;
    wp_config.intr_type = GPIO_INTR_DISABLE;
    esp_err_t result = gpio_config(&wp_config);
    if (result != ESP_OK) {
        return result;
    }

    i2c_master_bus_config_t bus_config{};
    bus_config.clk_source = I2C_CLK_SRC_DEFAULT;
    bus_config.i2c_port = vault::board::kEepromBusPort;
    bus_config.sda_io_num = vault::board::kEepromSda;
    bus_config.scl_io_num = vault::board::kEepromScl;
    bus_config.glitch_ignore_cnt = 7;
    bus_config.flags.enable_internal_pullup = true;
    result = i2c_new_master_bus(&bus_config, &bus_);
    if (result != ESP_OK) {
        return result;
    }

    for (const EepromCopy copy : {EepromCopy::Primary, EepromCopy::Backup}) {
        i2c_device_config_t device_config{};
        device_config.dev_addr_length = I2C_ADDR_BIT_LEN_7;
        device_config.device_address = address_for(copy);
        device_config.scl_speed_hz = kBusFrequencyHz;
        result = i2c_master_bus_add_device(
            bus_, &device_config, &devices_[index(copy)]);
        if (result != ESP_OK) {
            return result;
        }
    }
    return refresh_health();
}

EepromHealth Eeprom24lc512Pair::health() const {
    return {present_[index(EepromCopy::Primary)],
            present_[index(EepromCopy::Backup)]};
}

EepromDiagnostic Eeprom24lc512Pair::last_diagnostic() const {
    return last_diagnostic_;
}

int Eeprom24lc512Pair::last_write_enable_level(const EepromCopy copy) const {
    return last_write_enable_levels_[index(copy)];
}

esp_err_t Eeprom24lc512Pair::refresh_health() {
    if (bus_ == nullptr) {
        return ESP_ERR_INVALID_STATE;
    }
    present_[index(EepromCopy::Primary)] =
        i2c_master_probe(bus_, kPrimaryAddress, 20) == ESP_OK;
    present_[index(EepromCopy::Backup)] =
        i2c_master_probe(bus_, kBackupAddress, 20) == ESP_OK;
    return health().any_present() ? ESP_OK : ESP_ERR_NOT_FOUND;
}

esp_err_t Eeprom24lc512Pair::read(const EepromCopy copy,
                                  const std::uint16_t address,
                                  std::uint8_t* output,
                                  const std::size_t size) const {
    if (output == nullptr || !range_valid(address, size)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!present_[index(copy)] || devices_[index(copy)] == nullptr) {
        return ESP_ERR_NOT_FOUND;
    }
    if (size == 0) {
        return ESP_OK;
    }

    const std::array<std::uint8_t, 2> address_bytes{
        static_cast<std::uint8_t>(address >> 8),
        static_cast<std::uint8_t>(address & 0xFF),
    };
    const esp_err_t result = i2c_master_transmit_receive(devices_[index(copy)],
                                                        address_bytes.data(),
                                                        address_bytes.size(),
                                                        output,
                                                        size,
                                                        kTransactionTimeoutMs);
    last_diagnostic_ = {
        copy, EepromDiagnosticOperation::Read, address, result};
    return result;
}

/**
 * @details Divide la operacion en paginas sin cruzar sus limites y realiza
 * ack_poll despues de cada fragmento. La copia debe tener WP desactivado.
 */
esp_err_t Eeprom24lc512Pair::write(const EepromCopy copy,
                                   std::uint16_t address,
                                   const std::uint8_t* data,
                                   std::size_t size) {
    if (data == nullptr || !range_valid(address, size)) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!present_[index(copy)] || devices_[index(copy)] == nullptr) {
        return ESP_ERR_NOT_FOUND;
    }
    if (!write_enabled_[index(copy)]) {
        return ESP_ERR_INVALID_STATE;
    }

    while (size != 0) {
        const std::size_t chunk_size = std::min(
            geometry::page_chunk_size(address, size), kMaxWriteChunkSize);
        std::array<std::uint8_t, kPageSize + 2> packet{};
        packet[0] = static_cast<std::uint8_t>(address >> 8);
        packet[1] = static_cast<std::uint8_t>(address & 0xFF);
        std::memcpy(packet.data() + 2, data, chunk_size);

        if (vault::testing::should_fail(
                vault::testing::FaultPoint::BeforeEepromPageWrite)) {
            return ESP_FAIL;
        }
        esp_err_t result = i2c_master_transmit(devices_[index(copy)],
                                               packet.data(),
                                               chunk_size + 2,
                                               kTransactionTimeoutMs);
        last_diagnostic_ = {
            copy, EepromDiagnosticOperation::Write, address, result};
        if (result != ESP_OK) {
            return result;
        }
        if (vault::testing::should_fail(
                vault::testing::FaultPoint::AfterEepromPageWrite)) {
            return ESP_FAIL;
        }
        esp_rom_delay_us(kWriteCycleDelayUs);

        address = static_cast<std::uint16_t>(address + chunk_size);
        data += chunk_size;
        size -= chunk_size;
    }
    return ESP_OK;
}

esp_err_t Eeprom24lc512Pair::enable_writes(const EepromCopy copy) {
    const gpio_num_t pin = wp_pin(copy);
    esp_err_t result = gpio_set_direction(pin, GPIO_MODE_INPUT_OUTPUT_OD);
    if (result == ESP_OK) {
        result = gpio_set_level(pin, 0);
    }
    if (result == ESP_OK) {
        last_write_enable_levels_[index(copy)] =
            static_cast<std::int8_t>(gpio_get_level(pin));
        write_enabled_[index(copy)] = true;
    } else {
        last_write_enable_levels_[index(copy)] = -1;
    }
    return result;
}

esp_err_t Eeprom24lc512Pair::protect(const EepromCopy copy) {
    // Alta impedancia deja que el pull-up externo de 10 kOhm eleve WP. El
    // pull-up interno solo es una salvaguarda para prototipos sin la resistencia.
    const gpio_num_t pin = wp_pin(copy);
    esp_err_t result = gpio_set_direction(pin, GPIO_MODE_INPUT);
    if (result == ESP_OK) {
        result = gpio_pullup_en(pin);
    }
    write_enabled_[index(copy)] = false;
    return result;
}

void Eeprom24lc512Pair::protect_all() {
    static_cast<void>(protect(EepromCopy::Primary));
    static_cast<void>(protect(EepromCopy::Backup));
}

#if CONFIG_VAULT_TEST_HOOKS
esp_err_t Eeprom24lc512Pair::attempt_protected_write_for_test(
    const EepromCopy copy,
    const std::uint16_t address,
    const std::uint8_t value) {
    const std::size_t copy_index = index(copy);
    if (!present_[copy_index] || devices_[copy_index] == nullptr) {
        return ESP_ERR_NOT_FOUND;
    }
    if (write_enabled_[copy_index]) {
        return ESP_ERR_INVALID_STATE;
    }

    const std::array<std::uint8_t, 3> packet{
        static_cast<std::uint8_t>(address >> 8),
        static_cast<std::uint8_t>(address & 0xFF),
        value,
    };
    const esp_err_t result = i2c_master_transmit(devices_[copy_index],
                                                 packet.data(),
                                                 packet.size(),
                                                 kTransactionTimeoutMs);
    last_diagnostic_ = {
        copy, EepromDiagnosticOperation::Write, address, result};
    if (result == ESP_OK) {
        esp_rom_delay_us(kWriteCycleDelayUs);
    }
    return result;
}
#endif

std::size_t Eeprom24lc512Pair::index(const EepromCopy copy) {
    return static_cast<std::size_t>(copy);
}

std::uint8_t Eeprom24lc512Pair::address_for(const EepromCopy copy) {
    return copy == EepromCopy::Primary ? kPrimaryAddress : kBackupAddress;
}

esp_err_t Eeprom24lc512Pair::ack_poll(const EepromCopy copy,
                                     const std::uint16_t address) const {
    const std::int64_t deadline = esp_timer_get_time() + kAckPollingTimeoutUs;
    do {
        const esp_err_t result =
            i2c_master_probe(bus_, address_for(copy), 1);
        if (result == ESP_OK) {
            last_diagnostic_ = {
                copy, EepromDiagnosticOperation::AckPoll, address, ESP_OK};
            return ESP_OK;
        }
        taskYIELD();
    } while (esp_timer_get_time() < deadline);
    last_diagnostic_ = {
        copy, EepromDiagnosticOperation::AckPoll, address, ESP_ERR_TIMEOUT};
    return ESP_ERR_TIMEOUT;
}

bool Eeprom24lc512Pair::range_valid(const std::uint16_t address,
                                   const std::size_t size) const {
    return geometry::range_valid(address, size);
}

}  // namespace vault::storage
