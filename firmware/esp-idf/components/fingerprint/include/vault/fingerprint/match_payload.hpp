#pragma once

#include <cstddef>
#include <cstdint>

namespace vault::fingerprint {

enum class MatchPayloadStatus { Invalid, Matched, NotMatched, SensorError };

struct DecodedMatchPayload {
    MatchPayloadStatus status{MatchPayloadStatus::Invalid};
    std::uint16_t score{0};
    std::uint8_t confirmation_code{0xFF};
};

// Solo interpreta un payload cuya cabecera y checksum ya fueron validados.
// 0x08 con tres bytes fue observado en hardware el 2026-10-16. La puntuacion
// no transforma un rechazo en coincidencia. Se conserva tambien el ACK corto.
[[nodiscard]] constexpr DecodedMatchPayload decode_match_payload(
    const std::uint8_t* payload, const std::size_t size) {
    DecodedMatchPayload decoded{};
    if (payload == nullptr || size == 0) return decoded;
    decoded.confirmation_code = payload[0];
    if (payload[0] != 0x00 && payload[0] != 0x08) {
        decoded.status = MatchPayloadStatus::SensorError;
        return decoded;
    }
    if (size != 3 && !(payload[0] == 0x08 && size == 1)) return decoded;
    if (size == 3) {
        decoded.score = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(payload[1]) << 8) | payload[2]);
    }
    decoded.status = payload[0] == 0x00 ? MatchPayloadStatus::Matched
                                      : MatchPayloadStatus::NotMatched;
    return decoded;
}

}  // namespace vault::fingerprint
