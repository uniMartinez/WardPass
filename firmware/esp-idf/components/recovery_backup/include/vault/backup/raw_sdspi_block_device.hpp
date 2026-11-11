/**
 * @file raw_sdspi_block_device.hpp
 * @brief Transporte de bloques raw sobre una microSD conectada por SDSPI.
 * @ingroup recovery
 */
#pragma once

#include <cstdint>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "sdmmc_cmd.h"

#include "vault/board/pins.hpp"
#include "vault/backup/raw_block_device.hpp"

namespace vault::backup {

/** @brief Pines necesarios para conectar una tarjeta microSD por SDSPI. */
struct SdSpiPinMap {
    gpio_num_t sclk;
    gpio_num_t mosi;
    gpio_num_t miso;
    gpio_num_t cs;
};

inline constexpr SdSpiPinMap kProductSdSpiPins{
    vault::board::kSdSclk, vault::board::kSdMosi,
    vault::board::kSdMiso, vault::board::kSdCs};

/**
 * @brief Implementa RawBlockDevice sobre una tarjeta microSD por SDSPI.
 *
 * La instancia es propietaria del bus y del dispositivo creados durante
 * initialize(). El destructor libera esos recursos mediante shutdown().
 */
class RawSdSpiBlockDevice final : public RawBlockDevice {
public:
    explicit RawSdSpiBlockDevice(spi_host_device_t spi_host = SPI2_HOST);
    ~RawSdSpiBlockDevice() override;

    RawSdSpiBlockDevice(const RawSdSpiBlockDevice&) = delete;
    RawSdSpiBlockDevice& operator=(const RawSdSpiBlockDevice&) = delete;

    /**
     * @brief Inicializa el bus y valida la capacidad minima del medio.
     * @param pins Conexion fisica que se debe utilizar.
     * @return `ESP_OK` si el medio queda listo; un codigo de error de ESP-IDF
     *         si falla la inicializacion o la capacidad no es suficiente.
     * @pre Debe existir autenticacion local y confirmacion explicita del
     *      usuario. El controlador no realiza deteccion automatica al arrancar.
     */
    [[nodiscard]] esp_err_t initialize(const SdSpiPinMap& pins);

    /** @brief Libera el dispositivo y el bus, y deja la instancia no lista. */
    void shutdown();

    [[nodiscard]] bool ready() const override;
    [[nodiscard]] std::uint32_t block_count() const override;
    [[nodiscard]] esp_err_t read_blocks(std::uint32_t first_block,
                                        std::uint32_t block_count,
                                        void* output) override;
    [[nodiscard]] esp_err_t write_blocks(std::uint32_t first_block,
                                         std::uint32_t block_count,
                                         const void* input) override;

private:
    [[nodiscard]] bool range_valid(std::uint32_t first_block,
                                   std::uint32_t requested_blocks) const;

    spi_host_device_t spi_host_;
    sdmmc_host_t host_{};
    sdmmc_card_t card_{};
    int device_handle_{-1};
    std::uint32_t block_count_{0};
    bool bus_initialized_{false};
    bool host_initialized_{false};
    bool device_initialized_{false};
    bool ready_{false};
};

}  // namespace vault::backup
