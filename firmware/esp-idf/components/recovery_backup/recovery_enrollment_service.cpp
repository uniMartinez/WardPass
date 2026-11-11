/**
 * @file recovery_enrollment_service.cpp
 * @brief Creacion y confirmacion local de la Recovery key.
 */
#include "vault/backup/recovery_enrollment_service.hpp"
#include "vault/crypto/pbkdf2_policy.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace vault::backup {
namespace {

constexpr std::array<char, 32> kCrockfordAlphabet{
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D',
    'E', 'F', 'G', 'H', 'J', 'K', 'M', 'N', 'P', 'Q', 'R', 'S', 'T', 'V',
    'W', 'X', 'Y', 'Z'};

bool all_zero(const std::uint8_t* input, const std::size_t input_size) {
    return std::all_of(input, input + input_size,
                       [](const std::uint8_t value) { return value == 0; });
}

int decode_symbol(const char symbol) {
    const auto found =
        std::find(kCrockfordAlphabet.begin(), kCrockfordAlphabet.end(), symbol);
    if (found == kCrockfordAlphabet.end()) {
        return -1;
    }
    return static_cast<int>(std::distance(kCrockfordAlphabet.begin(), found));
}

}  // namespace

RecoveryEnrollmentService::RecoveryEnrollmentService(
    vault::crypto::CryptoService& crypto,
    RecoveryBackupFormat& format,
    RecoveryConfigurationStore& store)
    : crypto_(crypto), format_(format), store_(store) {}

RecoveryEnrollmentService::~RecoveryEnrollmentService() {
    wipe_pending();
}

esp_err_t RecoveryEnrollmentService::encode_recovery_key(
    const std::uint8_t recovery_key[kRecoveryKeySize],
    RecoveryKeyPresentation& presentation) {
    if (recovery_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::array<char, kRecoveryKeyEncodedSize> encoded{};
    std::uint32_t accumulator = 0;
    unsigned bits = 0;
    std::size_t output_index = 0;
    for (std::size_t index = 0; index < kRecoveryKeySize; ++index) {
        accumulator = (accumulator << 8U) | recovery_key[index];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            encoded[output_index++] =
                kCrockfordAlphabet[(accumulator >> bits) & 0x1FU];
        }
    }
    if (bits != 0) {
        encoded[output_index++] =
            kCrockfordAlphabet[(accumulator << (5U - bits)) & 0x1FU];
    }
    if (output_index != encoded.size()) {
        wipe_presentation(presentation);
        return ESP_ERR_INVALID_SIZE;
    }
    for (std::size_t group = 0; group < kRecoveryKeyGroupCount; ++group) {
        std::copy_n(encoded.begin() + group * kRecoveryKeyGroupSize,
                    kRecoveryKeyGroupSize, presentation.groups[group].begin());
        presentation.groups[group][kRecoveryKeyGroupSize] = '\0';
    }
    vault::crypto::CryptoService::secure_zero(encoded.data(), encoded.size());
    return ESP_OK;
}

esp_err_t RecoveryEnrollmentService::decode_recovery_key(
    const RecoveryKeyPresentation& presentation,
    std::uint8_t recovery_key[kRecoveryKeySize]) {
    if (recovery_key == nullptr) {
        return ESP_ERR_INVALID_ARG;
    }
    std::uint32_t accumulator = 0;
    unsigned bits = 0;
    std::size_t output_index = 0;
    for (const auto& group : presentation.groups) {
        if (group[kRecoveryKeyGroupSize] != '\0') {
            vault::crypto::CryptoService::secure_zero(recovery_key,
                                                       kRecoveryKeySize);
            return ESP_ERR_INVALID_ARG;
        }
        for (std::size_t index = 0; index < kRecoveryKeyGroupSize; ++index) {
            const int value = decode_symbol(group[index]);
            if (value < 0) {
                vault::crypto::CryptoService::secure_zero(recovery_key,
                                                           kRecoveryKeySize);
                return ESP_ERR_INVALID_ARG;
            }
            accumulator = (accumulator << 5U) |
                          static_cast<std::uint32_t>(value);
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                if (output_index >= kRecoveryKeySize) {
                    vault::crypto::CryptoService::secure_zero(
                        recovery_key, kRecoveryKeySize);
                    return ESP_ERR_INVALID_SIZE;
                }
                recovery_key[output_index++] =
                    static_cast<std::uint8_t>(accumulator >> bits);
            }
        }
    }
    const std::uint32_t trailing_mask = (1U << bits) - 1U;
    if (output_index != kRecoveryKeySize || bits != 4 ||
        (accumulator & trailing_mask) != 0) {
        vault::crypto::CryptoService::secure_zero(recovery_key,
                                                   kRecoveryKeySize);
        return ESP_ERR_INVALID_CRC;
    }
    return ESP_OK;
}

void RecoveryEnrollmentService::wipe_presentation(
    RecoveryKeyPresentation& presentation) {
    vault::crypto::CryptoService::secure_zero(&presentation,
                                               sizeof(presentation));
}

esp_err_t RecoveryEnrollmentService::generate_challenges() {
    challenge_groups_.fill(0);
    std::size_t generated = 0;
    while (generated < challenge_groups_.size()) {
        std::uint8_t candidate = 0;
        esp_err_t result = crypto_.random(&candidate, sizeof(candidate));
        if (result != ESP_OK) {
            return result;
        }
        // 247 es el mayor multiplo de 13 que cabe en un octeto. Se descarta
        // el resto para evitar sesgo modular.
        if (candidate >= 247) {
            continue;
        }
        const std::uint8_t group = static_cast<std::uint8_t>(candidate % 13U + 1U);
        if (std::find(challenge_groups_.begin(),
                      challenge_groups_.begin() + generated,
                      group) == challenge_groups_.begin() + generated) {
            challenge_groups_[generated++] = group;
        }
    }
    return ESP_OK;
}

/**
 * @details Genera el secreto y los parametros del sobre, prepara su presentacion
 * en grupos y selecciona desafios sin guardar aun la configuracion.
 */
esp_err_t RecoveryEnrollmentService::begin(
    const std::uint8_t* master_password,
    const std::size_t password_size,
    const std::uint32_t pbkdf2_iterations,
    const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) {
    if (pending_ || master_password == nullptr || password_size == 0 ||
        password_size > kMaxPasswordSize || vault_key == nullptr ||
        pbkdf2_iterations < kRecoveryMinimumPbkdf2Iterations ||
        pbkdf2_iterations > kRecoveryMaximumPbkdf2Iterations) {
        return ESP_ERR_INVALID_ARG;
    }
    bool exists = false;
    esp_err_t result = store_.record_exists(exists);
    if (result != ESP_OK) {
        return result;
    }
    if (exists) {
        return ESP_ERR_INVALID_STATE;
    }

    wipe_pending();
    parameters_ = RecoveryEnvelopeParameters{};
    parameters_.pbkdf2_iterations = vault::crypto::kProductPbkdf2Iterations;
    std::memcpy(password_.data(), master_password, password_size);
    password_size_ = password_size;
    std::memcpy(vault_key_.data(), vault_key, vault_key_.size());

    result = crypto_.random(parameters_.vault_id.data(),
                            parameters_.vault_id.size());
    if (result == ESP_OK) {
        result = crypto_.random(parameters_.password_salt.data(),
                                parameters_.password_salt.size());
    }
    if (result == ESP_OK) {
        result = crypto_.random(parameters_.recovery_mix_salt.data(),
                                parameters_.recovery_mix_salt.size());
    }
    if (result == ESP_OK) {
        result = crypto_.random(parameters_.recovery_nonce.data(),
                                parameters_.recovery_nonce.size());
    }
    if (result == ESP_OK) {
        result = crypto_.random(recovery_key_.data(), recovery_key_.size());
    }
    if (result == ESP_OK &&
        (all_zero(parameters_.vault_id.data(), parameters_.vault_id.size()) ||
         all_zero(parameters_.password_salt.data(),
                  parameters_.password_salt.size()) ||
         all_zero(parameters_.recovery_mix_salt.data(),
                  parameters_.recovery_mix_salt.size()) ||
         all_zero(parameters_.recovery_nonce.data(),
                  parameters_.recovery_nonce.size()) ||
         all_zero(recovery_key_.data(), recovery_key_.size()))) {
        result = ESP_ERR_INVALID_STATE;
    }
    if (result == ESP_OK) {
        result = encode_recovery_key(recovery_key_.data(), presentation_);
    }
    if (result == ESP_OK) {
        result = generate_challenges();
    }
    if (result == ESP_OK) {
        pending_ = true;
    } else {
        wipe_pending();
    }
    return result;
}

bool RecoveryEnrollmentService::pending_confirmation() const {
    return pending_;
}

esp_err_t RecoveryEnrollmentService::copy_presentation(
    RecoveryKeyPresentation& presentation) const {
    if (!pending_) {
        return ESP_ERR_INVALID_STATE;
    }
    presentation = presentation_;
    return ESP_OK;
}

esp_err_t RecoveryEnrollmentService::copy_challenge_group_numbers(
    std::array<std::uint8_t, kRecoveryChallengeCount>& group_numbers) const {
    if (!pending_) {
        return ESP_ERR_INVALID_STATE;
    }
    group_numbers = challenge_groups_;
    return ESP_OK;
}

/**
 * @details Comprueba los grupos solicitados contra el secreto pendiente y solo
 * entonces persiste la configuracion autenticada y limpia el estado temporal.
 */
esp_err_t RecoveryEnrollmentService::confirm(
    const std::array<RecoveryGroupAnswer, kRecoveryChallengeCount>& answers) {
    if (!pending_) {
        return ESP_ERR_INVALID_STATE;
    }
    std::array<bool, kRecoveryChallengeCount> answered{};
    bool valid = true;
    for (const auto& answer : answers) {
        const auto challenge =
            std::find(challenge_groups_.begin(), challenge_groups_.end(),
                      answer.group_number);
        if (challenge == challenge_groups_.end()) {
            valid = false;
            continue;
        }
        const std::size_t challenge_index =
            static_cast<std::size_t>(challenge - challenge_groups_.begin());
        if (answered[challenge_index]) {
            valid = false;
            continue;
        }
        answered[challenge_index] = true;
        const auto& expected = presentation_.groups[answer.group_number - 1U];
        valid = valid && vault::crypto::CryptoService::constant_time_equal(
                             reinterpret_cast<const std::uint8_t*>(
                                 answer.value.data()),
                             reinterpret_cast<const std::uint8_t*>(
                                 expected.data()),
                             kRecoveryKeyGroupSize);
    }
    valid = valid &&
            std::all_of(answered.begin(), answered.end(),
                        [](const bool value) { return value; });
    if (!valid) {
        wipe_pending();
        return ESP_ERR_INVALID_STATE;
    }

    std::array<std::uint8_t, kRecoveryWrapperSize> wrapper{};
    esp_err_t result = format_.create_wrapper(
        parameters_, password_.data(), password_size_, recovery_key_.data(),
        vault_key_.data(), wrapper.data());
    if (result == ESP_OK) {
        result = store_.save(parameters_, wrapper.data(), vault_key_.data());
    }
    vault::crypto::CryptoService::secure_zero(wrapper.data(), wrapper.size());
    wipe_pending();
    return result;
}

void RecoveryEnrollmentService::cancel() {
    wipe_pending();
}

void RecoveryEnrollmentService::wipe_pending() {
    vault::crypto::CryptoService::secure_zero(&parameters_,
                                               sizeof(parameters_));
    vault::crypto::CryptoService::secure_zero(recovery_key_.data(),
                                               recovery_key_.size());
    vault::crypto::CryptoService::secure_zero(vault_key_.data(),
                                               vault_key_.size());
    vault::crypto::CryptoService::secure_zero(password_.data(),
                                               password_.size());
    wipe_presentation(presentation_);
    challenge_groups_.fill(0);
    password_size_ = 0;
    pending_ = false;
}

static_assert(kRecoveryKeyEncodedSize ==
              kRecoveryKeyGroupSize * kRecoveryKeyGroupCount);

}  // namespace vault::backup
