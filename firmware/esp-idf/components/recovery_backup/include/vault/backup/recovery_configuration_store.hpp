/**
 * @file recovery_configuration_store.hpp
 * @brief Persistencia NVS del sobre estable de recuperacion.
 * @ingroup recovery
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/backup/recovery_backup_format.hpp"
#include "vault/crypto/crypto_service.hpp"

namespace vault::backup {

/**
 * @brief Persiste en NVS el sobre estable y sus parametros publicos.
 * @security El registro no contiene la contrasena maestra ni la clave de
 * recuperacion. Su autenticidad se verifica con una clave derivada de la
 * Vault key antes de entregar los datos al llamador.
 */
class RecoveryConfigurationStore final {
public:
    static constexpr std::size_t kSerializedRecordSize = 160;

    RecoveryConfigurationStore(vault::crypto::CryptoService& crypto,
                               RecoveryBackupFormat& format);

    /**
     * @brief Consulta si existe un registro de recuperacion en NVS.
     * @param[out] exists Recibe `true` si el registro esta presente.
     * @return `ESP_OK` si la consulta termina correctamente.
     */
    [[nodiscard]] esp_err_t record_exists(bool& exists) const;

    /**
     * @brief Codifica, autentica y guarda la configuracion de recuperacion.
     * @param parameters Parametros publicos del sobre.
     * @param wrapper Vault key envuelta para recuperacion.
     * @param vault_key Clave usada para autenticar el registro.
     * @return `ESP_OK` si NVS confirma la escritura.
     */
    [[nodiscard]] esp_err_t save(
        const RecoveryEnvelopeParameters& parameters,
        const std::uint8_t wrapper[kRecoveryWrapperSize],
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize]) const;

    /**
     * @brief Carga y autentica la configuracion persistida.
     * @param vault_key Clave usada para validar el registro.
     * @param[out] parameters Parametros publicos autenticados.
     * @param[out] wrapper Sobre autenticado de la Vault key.
     * @return `ESP_OK` si el registro existe, tiene formato valido y autentica.
     */
    [[nodiscard]] esp_err_t load(
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        RecoveryEnvelopeParameters& parameters,
        std::uint8_t wrapper[kRecoveryWrapperSize]) const;

private:
    [[nodiscard]] esp_err_t encode_authenticated_record(
        const RecoveryEnvelopeParameters& parameters,
        const std::uint8_t wrapper[kRecoveryWrapperSize],
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        std::array<std::uint8_t, kSerializedRecordSize>& output) const;

    [[nodiscard]] esp_err_t decode_authenticated_record(
        const std::array<std::uint8_t, kSerializedRecordSize>& input,
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        RecoveryEnvelopeParameters& parameters,
        std::uint8_t wrapper[kRecoveryWrapperSize]) const;

    vault::crypto::CryptoService& crypto_;
    RecoveryBackupFormat& format_;
};

}  // namespace vault::backup
