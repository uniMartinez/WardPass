/**
 * @file raw_block_device.hpp
 * @brief Abstraccion de bloques logicos para el medio de recuperacion.
 * @ingroup recovery
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

namespace vault::backup {

/**
 * @brief Contrato de acceso a un medio organizado en bloques de 512 bytes.
 *
 * Las implementaciones deben rechazar rangos fuera del medio y no deben
 * interpretar el contenido almacenado.
 */
class RawBlockDevice {
public:
    static constexpr std::size_t kLogicalBlockSize = 512;
    static constexpr std::uint32_t kMinimumRecoveryBlocks = 520;

    virtual ~RawBlockDevice() = default;

    /** @return `true` cuando el transporte admite operaciones de E/S. */
    [[nodiscard]] virtual bool ready() const = 0;

    /** @return Numero de bloques logicos disponibles en el medio. */
    [[nodiscard]] virtual std::uint32_t block_count() const = 0;

    /**
     * @brief Lee bloques contiguos sin interpretar su contenido.
     * @param first_block Primer bloque logico que se debe leer.
     * @param block_count Cantidad de bloques contiguos.
     * @param output Buffer con capacidad para `block_count * 512` bytes.
     * @return `ESP_OK` si la lectura termina correctamente; un codigo de error
     *         de ESP-IDF en caso contrario.
     */
    [[nodiscard]] virtual esp_err_t read_blocks(std::uint32_t first_block,
                                                std::uint32_t block_count,
                                                void* output) = 0;

    /**
     * @brief Escribe bloques contiguos sin modificar su representacion.
     * @param first_block Primer bloque logico que se debe escribir.
     * @param block_count Cantidad de bloques contiguos.
     * @param input Buffer de `block_count * 512` bytes.
     * @return `ESP_OK` si la escritura termina correctamente; un codigo de
     *         error de ESP-IDF en caso contrario.
     */
    [[nodiscard]] virtual esp_err_t write_blocks(std::uint32_t first_block,
                                                 std::uint32_t block_count,
                                                 const void* input) = 0;
};

}  // namespace vault::backup
