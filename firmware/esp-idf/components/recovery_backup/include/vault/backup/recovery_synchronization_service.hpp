/**
 * @file recovery_synchronization_service.hpp
 * @brief Sincronizacion explicita del repositorio con la microSD.
 * @ingroup recovery
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/auth/authentication_service.hpp"
#include "vault/backup/recovery_backup_store.hpp"
#include "vault/backup/recovery_configuration_store.hpp"
#include "vault/repository/account_repository.hpp"

namespace vault::backup {

/**
 * @brief Orquesta una sincronizacion local, autenticada y explicita.
 *
 * Obtiene una instantanea autenticada del repositorio y la entrega al almacén
 * A/B de recuperacion junto con la configuracion persistida.
 */
class RecoverySynchronizationService final {
public:
    RecoverySynchronizationService(
        RecoveryBackupStore& backup,
        RecoveryConfigurationStore& configuration,
        vault::repository::AccountRepository& repository,
        vault::auth::AuthenticationService& authentication);

    /**
     * @brief Sincroniza la ultima generacion autenticada con el medio listo.
     * @param[out] image Buffer para exportar la imagen del repositorio.
     * @param image_capacity Capacidad del buffer de imagen.
     * @param[out] comparison_image Buffer independiente para comparar copias.
     * @param comparison_image_capacity Capacidad del buffer de comparacion.
     * @param[out] verification_image Buffer para verificar la escritura raw.
     * @param verification_image_capacity Capacidad del buffer de verificacion.
     * @param[out] sync_result Indica si se publico una generacion nueva.
     * @return `ESP_OK` si el estado del medio queda sincronizado y verificado.
     * @pre El llamador debe inicializar el transporte despues de autenticar y
     *      obtener confirmacion local. Este metodo no formatea el medio.
     */
    [[nodiscard]] esp_err_t synchronize_explicit(
        std::uint8_t* image,
        std::size_t image_capacity,
        std::uint8_t* comparison_image,
        std::size_t comparison_image_capacity,
        std::uint8_t* verification_image,
        std::size_t verification_image_capacity,
        RecoveryBackupSyncResult& sync_result);

private:
    RecoveryBackupStore& backup_;
    RecoveryConfigurationStore& configuration_;
    vault::repository::AccountRepository& repository_;
    vault::auth::AuthenticationService& authentication_;
};

}  // namespace vault::backup
