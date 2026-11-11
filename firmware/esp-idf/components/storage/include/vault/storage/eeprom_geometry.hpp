/**
 * @file eeprom_geometry.hpp
 * @brief Limites y calculos de pagina para una EEPROM 24LC512.
 * @ingroup repository
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace vault::storage::geometry {

inline constexpr std::size_t kCapacity = 65'536;
inline constexpr std::size_t kPageSize = 128;

/**
 * @brief Comprueba que un intervalo cabe en una EEPROM completa.
 * @param address Desplazamiento inicial en bytes.
 * @param size Cantidad de bytes del intervalo.
 * @return `true` si `[address, address + size)` queda dentro de la capacidad.
 */
[[nodiscard]] constexpr bool range_valid(const std::size_t address,
                                         const std::size_t size) {
    return address <= kCapacity && size <= kCapacity - address;
}

/**
 * @brief Calcula cuantos bytes pueden escribirse sin cruzar una pagina.
 * @param address Direccion inicial de la siguiente escritura.
 * @param remaining Bytes que aun faltan por escribir.
 * @return Menor valor entre `remaining` y el espacio restante de la pagina.
 */
[[nodiscard]] constexpr std::size_t page_chunk_size(
    const std::uint16_t address,
    const std::size_t remaining) {
    const std::size_t page_offset = address % kPageSize;
    return std::min(remaining, kPageSize - page_offset);
}

}  // namespace vault::storage::geometry
