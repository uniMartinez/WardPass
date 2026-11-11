#include "vault/repository/password_generator.hpp"

#include <array>
#include <cstdint>
#include <utility>

namespace vault::repository {
namespace {

constexpr char kLowercase[] = "abcdefghijkmnopqrstuvwxyz";
constexpr char kUppercase[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
constexpr char kDigits[] = "23456789";
// Este conjunto evita caracteres de control y caracteres que no tienen una
// representación confiable en los dos mapas HID incluidos.
constexpr char kSymbols[] = "!#$%&()*+-./:=?@_";
constexpr char kAllCharacters[] =
    "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&()*+-./:=?@_";

template <std::size_t Size>
constexpr std::size_t character_count(const char (&)[Size]) {
    return Size - 1;
}

}  // namespace

PasswordGenerator::PasswordGenerator(vault::crypto::CryptoService& crypto)
    : crypto_(crypto) {}

esp_err_t PasswordGenerator::generate(const std::size_t length,
                                      char* output,
                                      const std::size_t output_capacity) const {
    if (output == nullptr || length < kMinimumLength || length > kMaximumLength ||
        output_capacity < length + 1) {
        return ESP_ERR_INVALID_ARG;
    }

    const std::array<std::pair<const char*, std::size_t>, 4> required{{
        {kLowercase, character_count(kLowercase)},
        {kUppercase, character_count(kUppercase)},
        {kDigits, character_count(kDigits)},
        {kSymbols, character_count(kSymbols)},
    }};
    for (std::size_t position = 0; position < required.size(); ++position) {
        std::size_t index = 0;
        const esp_err_t result = unbiased_index(required[position].second, index);
        if (result != ESP_OK) {
            return result;
        }
        output[position] = required[position].first[index];
    }
    for (std::size_t position = required.size(); position < length; ++position) {
        std::size_t index = 0;
        const esp_err_t result = unbiased_index(character_count(kAllCharacters), index);
        if (result != ESP_OK) {
            return result;
        }
        output[position] = kAllCharacters[index];
    }

    // Fisher-Yates con muestreo por rechazo, sin sesgo de módulo.
    for (std::size_t remaining = length; remaining > 1; --remaining) {
        std::size_t index = 0;
        const esp_err_t result = unbiased_index(remaining, index);
        if (result != ESP_OK) {
            return result;
        }
        std::swap(output[remaining - 1], output[index]);
    }
    output[length] = '\0';
    return ESP_OK;
}

esp_err_t PasswordGenerator::unbiased_index(const std::size_t upper_bound,
                                            std::size_t& index) const {
    if (upper_bound == 0 || upper_bound > 256) {
        return ESP_ERR_INVALID_ARG;
    }
    const std::uint16_t acceptance =
        static_cast<std::uint16_t>(256 - (256 % upper_bound));
    std::uint8_t random_byte = 0;
    do {
        const esp_err_t result = crypto_.random(&random_byte, sizeof(random_byte));
        if (result != ESP_OK) {
            return result;
        }
    } while (random_byte >= acceptance);
    index = random_byte % upper_bound;
    return ESP_OK;
}

}  // namespace vault::repository
