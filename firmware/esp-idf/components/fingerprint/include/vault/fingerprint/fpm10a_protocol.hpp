/**
 * @file fpm10a_protocol.hpp
 * @brief Serializacion y validacion de paquetes del protocolo FPM10A.
 * @ingroup hardware
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

namespace vault::fingerprint::protocol {

/** @name Constantes de trama FPM10A
 *  @{ */
inline constexpr std::uint16_t kPacketHeader = 0xEF01;
inline constexpr std::uint32_t kDefaultAddress = 0xFFFFFFFF;
inline constexpr std::uint8_t kCommandPacket = 0x01;
inline constexpr std::uint8_t kDataPacket = 0x02;
inline constexpr std::uint8_t kAcknowledgementPacket = 0x07;
inline constexpr std::uint8_t kEndDataPacket = 0x08;
inline constexpr std::size_t kMaximumCommandParameters = 16;
inline constexpr std::size_t kMaximumDataPayload = 256;
/** @} */

/** @brief Lee un entero big-endian de 16 bits. */
[[nodiscard]] std::uint16_t read_u16_be(const std::uint8_t* input);
/** @brief Escribe un entero big-endian de 16 bits. */
void write_u16_be(std::uint8_t* output, std::uint16_t value);
/** @brief Escribe un entero big-endian de 32 bits. */
void write_u32_be(std::uint8_t* output, std::uint32_t value);

/** @brief Construye una trama de comando con longitud y checksum. */
[[nodiscard]] esp_err_t build_command(std::uint8_t instruction,
                                      const std::uint8_t* parameters,
                                      std::size_t parameter_size,
                                      std::uint8_t* output,
                                      std::size_t output_capacity,
                                      std::size_t& output_size);

/** @brief Valida cabecera ACK y obtiene el tamano de respuesta. */
[[nodiscard]] esp_err_t validate_ack_header(
    const std::uint8_t header[9],
    std::size_t response_capacity,
    std::size_t& response_size);

/** @brief Comprueba el checksum de una respuesta ACK completa. */
[[nodiscard]] esp_err_t validate_ack_checksum(
    const std::uint8_t header[9],
    const std::uint8_t* response,
    std::size_t response_size,
    const std::uint8_t checksum[2]);

/** @brief Construye una trama de datos intermedia o final. */
[[nodiscard]] esp_err_t build_data_packet(std::uint8_t packet_type,
                                          const std::uint8_t* payload,
                                          std::size_t payload_size,
                                          std::uint8_t* output,
                                          std::size_t output_capacity,
                                          std::size_t& output_size);

/** @brief Valida una cabecera de datos y distingue la trama final. */
[[nodiscard]] esp_err_t validate_data_header(
    const std::uint8_t header[9],
    std::size_t payload_capacity,
    std::size_t& payload_size,
    bool& is_end_packet);

/** @brief Comprueba el checksum de una trama de datos. */
[[nodiscard]] esp_err_t validate_data_checksum(
    const std::uint8_t header[9],
    const std::uint8_t* payload,
    std::size_t payload_size,
    const std::uint8_t checksum[2]);

}  // namespace vault::fingerprint::protocol
