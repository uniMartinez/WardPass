/**
 * @file fpm10a_protocol.cpp
 * @brief Codificacion y validacion de paquetes del protocolo FPM10A.
 */
#include "vault/fingerprint/fpm10a_protocol.hpp"

#include <cstring>

namespace vault::fingerprint::protocol {
namespace {

[[nodiscard]] std::uint32_t read_u32_be(const std::uint8_t* input) {
    return (static_cast<std::uint32_t>(input[0]) << 24) |
           (static_cast<std::uint32_t>(input[1]) << 16) |
           (static_cast<std::uint32_t>(input[2]) << 8) |
           static_cast<std::uint32_t>(input[3]);
}

}  // namespace

std::uint16_t read_u16_be(const std::uint8_t* input) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(input[0]) << 8) | input[1]);
}

void write_u16_be(std::uint8_t* output, const std::uint16_t value) {
    output[0] = static_cast<std::uint8_t>(value >> 8);
    output[1] = static_cast<std::uint8_t>(value);
}

void write_u32_be(std::uint8_t* output, const std::uint32_t value) {
    output[0] = static_cast<std::uint8_t>(value >> 24);
    output[1] = static_cast<std::uint8_t>(value >> 16);
    output[2] = static_cast<std::uint8_t>(value >> 8);
    output[3] = static_cast<std::uint8_t>(value);
}

esp_err_t build_command(const std::uint8_t instruction,
                        const std::uint8_t* parameters,
                        const std::size_t parameter_size,
                        std::uint8_t* output,
                        const std::size_t output_capacity,
                        std::size_t& output_size) {
    output_size = 0;
    const std::size_t required_size = 12 + parameter_size;
    if (output == nullptr ||
        (parameters == nullptr && parameter_size != 0) ||
        parameter_size > kMaximumCommandParameters ||
        output_capacity < required_size) {
        return ESP_ERR_INVALID_ARG;
    }

    const std::uint16_t payload_length =
        static_cast<std::uint16_t>(parameter_size + 3);
    write_u16_be(output, kPacketHeader);
    write_u32_be(output + 2, kDefaultAddress);
    output[6] = kCommandPacket;
    write_u16_be(output + 7, payload_length);
    output[9] = instruction;
    if (parameter_size != 0) {
        std::memcpy(output + 10, parameters, parameter_size);
    }

    std::uint16_t checksum =
        kCommandPacket + output[7] + output[8] + instruction;
    for (std::size_t index = 0; index < parameter_size; ++index) {
        checksum = static_cast<std::uint16_t>(checksum + parameters[index]);
    }
    write_u16_be(output + 10 + parameter_size, checksum);
    output_size = required_size;
    return ESP_OK;
}

esp_err_t validate_ack_header(const std::uint8_t header[9],
                              const std::size_t response_capacity,
                              std::size_t& response_size) {
    response_size = 0;
    if (header == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (read_u16_be(header) != kPacketHeader ||
        read_u32_be(header + 2) != kDefaultAddress ||
        header[6] != kAcknowledgementPacket) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    const std::uint16_t received_length = read_u16_be(header + 7);
    if (received_length < 3 || received_length - 2 > response_capacity) {
        return ESP_ERR_INVALID_SIZE;
    }
    response_size = received_length - 2;
    return ESP_OK;
}

esp_err_t validate_ack_checksum(const std::uint8_t header[9],
                                const std::uint8_t* response,
                                const std::size_t response_size,
                                const std::uint8_t checksum[2]) {
    if (header == nullptr || checksum == nullptr ||
        (response == nullptr && response_size != 0)) {
        return ESP_ERR_INVALID_ARG;
    }
    std::uint16_t calculated =
        kAcknowledgementPacket + header[7] + header[8];
    for (std::size_t index = 0; index < response_size; ++index) {
        calculated = static_cast<std::uint16_t>(calculated + response[index]);
    }
    return calculated == read_u16_be(checksum) ? ESP_OK : ESP_ERR_INVALID_CRC;
}

esp_err_t build_data_packet(const std::uint8_t packet_type,
                            const std::uint8_t* payload,
                            const std::size_t payload_size,
                            std::uint8_t* output,
                            const std::size_t output_capacity,
                            std::size_t& output_size) {
    output_size = 0;
    const std::size_t required_size = 9 + payload_size + 2;
    if (payload == nullptr || output == nullptr || payload_size == 0 ||
        payload_size > kMaximumDataPayload ||
        (packet_type != kDataPacket && packet_type != kEndDataPacket) ||
        output_capacity < required_size) {
        return ESP_ERR_INVALID_ARG;
    }

    write_u16_be(output, kPacketHeader);
    write_u32_be(output + 2, kDefaultAddress);
    output[6] = packet_type;
    write_u16_be(output + 7,
                 static_cast<std::uint16_t>(payload_size + 2));
    std::memcpy(output + 9, payload, payload_size);

    std::uint16_t checksum = static_cast<std::uint16_t>(
        packet_type + output[7] + output[8]);
    for (std::size_t index = 0; index < payload_size; ++index) {
        checksum = static_cast<std::uint16_t>(checksum + payload[index]);
    }
    write_u16_be(output + 9 + payload_size, checksum);
    output_size = required_size;
    return ESP_OK;
}

esp_err_t validate_data_header(const std::uint8_t header[9],
                               const std::size_t payload_capacity,
                               std::size_t& payload_size,
                               bool& is_end_packet) {
    payload_size = 0;
    is_end_packet = false;
    if (header == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    if (read_u16_be(header) != kPacketHeader ||
        read_u32_be(header + 2) != kDefaultAddress ||
        (header[6] != kDataPacket && header[6] != kEndDataPacket)) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    const std::uint16_t received_length = read_u16_be(header + 7);
    if (received_length < 3 ||
        received_length - 2 > kMaximumDataPayload ||
        received_length - 2 > payload_capacity) {
        return ESP_ERR_INVALID_SIZE;
    }
    payload_size = received_length - 2;
    is_end_packet = header[6] == kEndDataPacket;
    return ESP_OK;
}

esp_err_t validate_data_checksum(const std::uint8_t header[9],
                                 const std::uint8_t* payload,
                                 const std::size_t payload_size,
                                 const std::uint8_t checksum[2]) {
    if (header == nullptr || checksum == nullptr ||
        (payload == nullptr && payload_size != 0) ||
        (header[6] != kDataPacket && header[6] != kEndDataPacket)) {
        return ESP_ERR_INVALID_ARG;
    }
    std::uint16_t calculated = static_cast<std::uint16_t>(
        header[6] + header[7] + header[8]);
    for (std::size_t index = 0; index < payload_size; ++index) {
        calculated = static_cast<std::uint16_t>(calculated + payload[index]);
    }
    return calculated == read_u16_be(checksum) ? ESP_OK : ESP_ERR_INVALID_CRC;
}

}  // namespace vault::fingerprint::protocol
