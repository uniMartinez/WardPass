/**
 * @file recovery_enrollment_service.hpp
 * @brief Alta guiada y confirmacion de la clave de recuperacion.
 * @ingroup recovery
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/backup/recovery_backup_format.hpp"
#include "vault/backup/recovery_configuration_store.hpp"
#include "vault/crypto/crypto_service.hpp"

namespace vault::backup {

inline constexpr std::size_t kRecoveryKeyEncodedSize = 52;
inline constexpr std::size_t kRecoveryKeyGroupSize = 4;
inline constexpr std::size_t kRecoveryKeyGroupCount = 13;
inline constexpr std::size_t kRecoveryChallengeCount = 3;

/** @brief Clave de recuperacion dividida en grupos terminados en nulo. */
struct RecoveryKeyPresentation {
    std::array<std::array<char, kRecoveryKeyGroupSize + 1>,
               kRecoveryKeyGroupCount>
        groups{};
};

/** @brief Respuesta a uno de los grupos solicitados para confirmacion. */
struct RecoveryGroupAnswer {
    std::uint8_t group_number{};
    std::array<char, kRecoveryKeyGroupSize> value{};
};

/**
 * @brief Crea una clave de recuperacion y exige confirmar grupos aleatorios.
 *
 * El material temporal se conserva solo mientras hay una confirmacion
 * pendiente. confirm(), cancel() y el destructor limpian ese estado.
 */
class RecoveryEnrollmentService final {
public:
    static constexpr std::size_t kMaxPasswordSize = 128;

    RecoveryEnrollmentService(vault::crypto::CryptoService& crypto,
                              RecoveryBackupFormat& format,
                              RecoveryConfigurationStore& store);
    ~RecoveryEnrollmentService();

    RecoveryEnrollmentService(const RecoveryEnrollmentService&) = delete;
    RecoveryEnrollmentService& operator=(const RecoveryEnrollmentService&) =
        delete;

    /**
     * @brief Inicia un alta y prepara la presentacion legible de la clave.
     * @param master_password Contrasena maestra en bytes.
     * @param password_size Longitud de la contrasena.
     * @param pbkdf2_iterations Parametro de compatibilidad validado; el alta usa la politica del producto.
     * @param vault_key Vault key que se debe envolver.
     * @return `ESP_OK` si se generan el sobre, la clave y el reto.
     */
    [[nodiscard]] esp_err_t begin(
        const std::uint8_t* master_password,
        std::size_t password_size,
        std::uint32_t pbkdf2_iterations,
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize]);

    /** @return `true` mientras existe un reto que puede confirmarse. */
    [[nodiscard]] bool pending_confirmation() const;

    /**
     * @brief Copia la representacion mostrable de la clave pendiente.
     * @param[out] presentation Grupos codificados de la clave.
     * @return `ESP_OK` si existe un alta pendiente.
     */
    [[nodiscard]] esp_err_t copy_presentation(
        RecoveryKeyPresentation& presentation) const;

    /**
     * @brief Copia los numeros de los grupos elegidos para el reto.
     * @param[out] group_numbers Tres numeros de grupo sin repetir.
     * @return `ESP_OK` si existe un alta pendiente.
     */
    [[nodiscard]] esp_err_t copy_challenge_group_numbers(
        std::array<std::uint8_t, kRecoveryChallengeCount>& group_numbers) const;

    /**
     * @brief Confirma los grupos solicitados y persiste la configuracion.
     * @param answers Tres respuestas, admitidas en cualquier orden.
     * @return `ESP_OK` si todas las respuestas coinciden y se guarda el sobre.
     * @post Una respuesta incorrecta, repetida o ajena al reto cancela el alta
     *       y borra el material temporal.
     */
    [[nodiscard]] esp_err_t confirm(
        const std::array<RecoveryGroupAnswer, kRecoveryChallengeCount>&
            answers);

    /** @brief Cancela el alta pendiente y borra el material temporal. */
    void cancel();

    [[nodiscard]] static esp_err_t encode_recovery_key(
        const std::uint8_t recovery_key[kRecoveryKeySize],
        RecoveryKeyPresentation& presentation);
    [[nodiscard]] static esp_err_t decode_recovery_key(
        const RecoveryKeyPresentation& presentation,
        std::uint8_t recovery_key[kRecoveryKeySize]);
    /** @brief Sobrescribe una presentacion que ya no debe conservarse. */
    static void wipe_presentation(RecoveryKeyPresentation& presentation);

private:
    [[nodiscard]] esp_err_t generate_challenges();
    void wipe_pending();

    vault::crypto::CryptoService& crypto_;
    RecoveryBackupFormat& format_;
    RecoveryConfigurationStore& store_;
    RecoveryEnvelopeParameters parameters_{};
    std::array<std::uint8_t, kRecoveryKeySize> recovery_key_{};
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key_{};
    std::array<std::uint8_t, kMaxPasswordSize> password_{};
    std::size_t password_size_{0};
    RecoveryKeyPresentation presentation_{};
    std::array<std::uint8_t, kRecoveryChallengeCount> challenge_groups_{};
    bool pending_{false};
};

}  // namespace vault::backup
