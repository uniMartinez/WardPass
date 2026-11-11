#include "vault/backup/raw_sdspi_block_device.hpp"

#include <algorithm>
#include <cstring>

#include "driver/sdspi_host.h"

namespace vault::backup {
namespace {

constexpr std::uint32_t kMaximumTransferBlocks = 8;

}  // namespace

RawSdSpiBlockDevice::RawSdSpiBlockDevice(const spi_host_device_t spi_host)
    : spi_host_(spi_host) {}

RawSdSpiBlockDevice::~RawSdSpiBlockDevice() {
    shutdown();
}

esp_err_t RawSdSpiBlockDevice::initialize(const SdSpiPinMap& pins) {
    if (ready_ || bus_initialized_ || host_initialized_ ||
        device_initialized_) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!GPIO_IS_VALID_OUTPUT_GPIO(pins.sclk) ||
        !GPIO_IS_VALID_OUTPUT_GPIO(pins.mosi) ||
        !GPIO_IS_VALID_GPIO(pins.miso) ||
        !GPIO_IS_VALID_OUTPUT_GPIO(pins.cs) ||
        pins.sclk == pins.mosi || pins.sclk == pins.miso ||
        pins.sclk == pins.cs || pins.mosi == pins.miso ||
        pins.mosi == pins.cs || pins.miso == pins.cs) {
        return ESP_ERR_INVALID_ARG;
    }

    gpio_config_t cs_configuration{};
    cs_configuration.pin_bit_mask = 1ULL << pins.cs;
    cs_configuration.mode = GPIO_MODE_OUTPUT;
    cs_configuration.pull_up_en = GPIO_PULLUP_ENABLE;
    esp_err_t result = gpio_config(&cs_configuration);
    if (result == ESP_OK) {
        result = gpio_set_level(pins.cs, 1);
    }

    spi_bus_config_t bus_configuration{};
    bus_configuration.mosi_io_num = pins.mosi;
    bus_configuration.miso_io_num = pins.miso;
    bus_configuration.sclk_io_num = pins.sclk;
    bus_configuration.quadwp_io_num = GPIO_NUM_NC;
    bus_configuration.quadhd_io_num = GPIO_NUM_NC;
    bus_configuration.max_transfer_sz = 8 * kLogicalBlockSize;
    if (result == ESP_OK) {
        result = spi_bus_initialize(spi_host_,
                                    &bus_configuration,
                                    SDSPI_DEFAULT_DMA);
        bus_initialized_ = result == ESP_OK;
    }
    if (result == ESP_OK) {
        result = sdspi_host_init();
        host_initialized_ = result == ESP_OK;
    }

    host_ = SDSPI_HOST_DEFAULT();
    host_.slot = spi_host_;
    host_.unaligned_multi_block_rw_max_chunk_size = 8;
    sdspi_device_config_t device_configuration =
        SDSPI_DEVICE_CONFIG_DEFAULT();
    device_configuration.host_id = spi_host_;
    device_configuration.gpio_cs = pins.cs;
    device_configuration.gpio_cd = SDSPI_SLOT_NO_CD;
    device_configuration.gpio_wp = SDSPI_SLOT_NO_WP;
    if (result == ESP_OK) {
        result = sdspi_host_init_device(&device_configuration,
                                        &device_handle_);
        device_initialized_ = result == ESP_OK;
    }
    if (result == ESP_OK) {
        host_.slot = device_handle_;
        std::memset(&card_, 0, sizeof(card_));
        result = sdmmc_card_init(&host_, &card_);
    }
    if (result == ESP_OK && card_.csd.sector_size != kLogicalBlockSize) {
        result = ESP_ERR_NOT_SUPPORTED;
    }
    if (result == ESP_OK &&
        card_.csd.capacity <
            static_cast<int>(kMinimumRecoveryBlocks)) {
        result = ESP_ERR_INVALID_SIZE;
    }
    if (result == ESP_OK) {
        block_count_ = static_cast<std::uint32_t>(card_.csd.capacity);
        ready_ = true;
        return ESP_OK;
    }
    shutdown();
    return result;
}

void RawSdSpiBlockDevice::shutdown() {
    ready_ = false;
    block_count_ = 0;
    std::memset(&card_, 0, sizeof(card_));
    if (device_initialized_) {
        static_cast<void>(sdspi_host_remove_device(device_handle_));
        device_initialized_ = false;
        device_handle_ = -1;
    }
    if (host_initialized_) {
        static_cast<void>(sdspi_host_deinit());
        host_initialized_ = false;
    }
    if (bus_initialized_) {
        static_cast<void>(spi_bus_free(spi_host_));
        bus_initialized_ = false;
    }
    host_ = {};
}

bool RawSdSpiBlockDevice::ready() const {
    return ready_;
}

std::uint32_t RawSdSpiBlockDevice::block_count() const {
    return ready_ ? block_count_ : 0;
}

esp_err_t RawSdSpiBlockDevice::read_blocks(
    const std::uint32_t first_block,
    const std::uint32_t requested_blocks,
    void* const output) {
    if (output == nullptr || requested_blocks == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready_) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!range_valid(first_block, requested_blocks)) {
        return ESP_ERR_INVALID_SIZE;
    }
    auto* bytes = static_cast<std::uint8_t*>(output);
    for (std::uint32_t completed = 0; completed < requested_blocks;) {
        const std::uint32_t count = std::min(
            kMaximumTransferBlocks, requested_blocks - completed);
        const esp_err_t result = sdmmc_read_sectors(
            &card_, bytes + completed * kLogicalBlockSize,
            first_block + completed, count);
        if (result != ESP_OK) {
            return result;
        }
        completed += count;
    }
    return ESP_OK;
}

esp_err_t RawSdSpiBlockDevice::write_blocks(
    const std::uint32_t first_block,
    const std::uint32_t requested_blocks,
    const void* const input) {
    if (input == nullptr || requested_blocks == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!ready_) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!range_valid(first_block, requested_blocks)) {
        return ESP_ERR_INVALID_SIZE;
    }
    const auto* bytes = static_cast<const std::uint8_t*>(input);
    for (std::uint32_t completed = 0; completed < requested_blocks;) {
        const std::uint32_t count = std::min(
            kMaximumTransferBlocks, requested_blocks - completed);
        const esp_err_t result = sdmmc_write_sectors(
            &card_, bytes + completed * kLogicalBlockSize,
            first_block + completed, count);
        if (result != ESP_OK) {
            return result;
        }
        completed += count;
    }
    return ESP_OK;
}

bool RawSdSpiBlockDevice::range_valid(
    const std::uint32_t first_block,
    const std::uint32_t requested_blocks) const {
    return first_block <= block_count_ &&
           requested_blocks <= block_count_ - first_block;
}

}  // namespace vault::backup
