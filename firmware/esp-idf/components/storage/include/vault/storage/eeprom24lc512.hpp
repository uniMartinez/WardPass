/**
 * @file eeprom24lc512.hpp
 * @brief Abstraccion replicada y controlador I2C de dos EEPROM 24LC512.
 * @ingroup repository
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "driver/i2c_master.h"
#include "esp_err.h"

namespace vault::storage {

/** @brief Identifica la EEPROM primaria o la replica de respaldo. */
enum class EepromCopy : std::uint8_t {
    Primary = 0,
    Backup = 1,
};

/** @brief Presencia observada de las dos EEPROM fisicas. */
struct EepromHealth {
    bool primary_present;
    bool backup_present;

    [[nodiscard]] bool both_present() const {
        return primary_present && backup_present;
    }

    [[nodiscard]] bool any_present() const {
        return primary_present || backup_present;
    }
};

/** @brief Operacion asociada al ultimo diagnostico del controlador. */
enum class EepromDiagnosticOperation : std::uint8_t {
    None = 0,
    Read,
    Write,
    AckPoll,
};

/** @brief Contexto de la ultima operacion de E/S que produjo un resultado. */
struct EepromDiagnostic {
    EepromCopy copy{EepromCopy::Primary};
    EepromDiagnosticOperation operation{EepromDiagnosticOperation::None};
    std::uint16_t address{0};
    esp_err_t result{ESP_OK};
};

/** @brief Interfaz inyectable para un par de EEPROM replicadas. */
class EepromPair {
public:
    virtual ~EepromPair() = default;

    [[nodiscard]] virtual EepromHealth health() const = 0;
    [[nodiscard]] virtual esp_err_t read(EepromCopy copy,
                                         std::uint16_t address,
                                         std::uint8_t* output,
                                         std::size_t size) const = 0;
    [[nodiscard]] virtual esp_err_t write(EepromCopy copy,
                                          std::uint16_t address,
                                          const std::uint8_t* data,
                                          std::size_t size) = 0;
    [[nodiscard]] virtual esp_err_t enable_writes(EepromCopy copy) = 0;
    [[nodiscard]] virtual esp_err_t protect(EepromCopy copy) = 0;
    virtual void protect_all() = 0;
};

/**
 * @brief Controla dos EEPROM 24LC512 por I2C y sus pines WP independientes.
 *
 * Las escrituras deben habilitarse explicitamente para una copia y la
 * proteccion puede restablecerse por copia o para ambas memorias.
 */
class Eeprom24lc512Pair final : public EepromPair {
public:
    static constexpr std::size_t kCapacity = 65'536;
    static constexpr std::size_t kPageSize = 128;
    static constexpr std::uint8_t kPrimaryAddress = 0x50;
    static constexpr std::uint8_t kBackupAddress = 0x51;

    Eeprom24lc512Pair() = default;
    ~Eeprom24lc512Pair();

    Eeprom24lc512Pair(const Eeprom24lc512Pair&) = delete;
    Eeprom24lc512Pair& operator=(const Eeprom24lc512Pair&) = delete;

    /**
     * @brief Inicializa el bus, registra ambos dispositivos y detecta presencia.
     * @return `ESP_OK` si el controlador queda inicializado.
     */
    [[nodiscard]] esp_err_t initialize();
    [[nodiscard]] EepromHealth health() const override;
    [[nodiscard]] EepromDiagnostic last_diagnostic() const;
    [[nodiscard]] int last_write_enable_level(EepromCopy copy) const;
    [[nodiscard]] esp_err_t refresh_health();

    /**
     * @brief Lee un intervalo de la copia seleccionada.
     * @param copy EEPROM de origen.
     * @param address Direccion inicial.
     * @param[out] output Buffer de destino.
     * @param size Cantidad de bytes solicitados.
     * @return `ESP_OK` si el rango es valido y la lectura termina.
     */
    [[nodiscard]] esp_err_t read(EepromCopy copy,
                                 std::uint16_t address,
                                 std::uint8_t* output,
                                 std::size_t size) const override;

    /**
     * @brief Escribe respetando paginas y espera la confirmacion de cada ciclo.
     * @param copy EEPROM de destino.
     * @param address Direccion inicial.
     * @param data Bytes que se deben escribir.
     * @param size Cantidad de bytes.
     * @return `ESP_OK` si todos los fragmentos se escriben correctamente.
     * @pre enable_writes() debe haber llevado WP a nivel bajo para esta copia.
     */
    [[nodiscard]] esp_err_t write(EepromCopy copy,
                                  std::uint16_t address,
                                  const std::uint8_t* data,
                                  std::size_t size) override;

    /** @brief Desactiva temporalmente la proteccion WP de una copia. */
    [[nodiscard]] esp_err_t enable_writes(EepromCopy copy) override;

    /** @brief Activa la proteccion WP de una copia. */
    [[nodiscard]] esp_err_t protect(EepromCopy copy) override;

    /** @brief Activa la proteccion WP de ambas copias. */
    void protect_all() override;

#if CONFIG_VAULT_TEST_HOOKS
    // Envía un byte sin desactivar WP. Solo sirve para comprobar en banco que
    // la protección física impide modificar la celda seleccionada.
    [[nodiscard]] esp_err_t attempt_protected_write_for_test(
        EepromCopy copy,
        std::uint16_t address,
        std::uint8_t value);
#endif

private:
    [[nodiscard]] static std::size_t index(EepromCopy copy);
    [[nodiscard]] static std::uint8_t address_for(EepromCopy copy);
    [[nodiscard]] esp_err_t ack_poll(EepromCopy copy,
                                     std::uint16_t address) const;
    [[nodiscard]] bool range_valid(std::uint16_t address, std::size_t size) const;

    i2c_master_bus_handle_t bus_{nullptr};
    std::array<i2c_master_dev_handle_t, 2> devices_{nullptr, nullptr};
    std::array<bool, 2> present_{false, false};
    std::array<bool, 2> write_enabled_{false, false};
    std::array<std::int8_t, 2> last_write_enable_levels_{-1, -1};
    mutable EepromDiagnostic last_diagnostic_{};
};

namespace eeprom_map {

/** @name Distribucion persistente del repositorio en EEPROM
 * @{ */
inline constexpr std::size_t kBlockSize = 512;
inline constexpr std::uint16_t kIndexA = 0x0000;
inline constexpr std::uint16_t kIndexB = 0x0200;
inline constexpr std::uint16_t kRecords = 0x0400;
inline constexpr std::size_t kMaxAccounts = 31;
inline constexpr std::size_t kSlotsPerAccount = 2;
inline constexpr std::size_t kUsedBytes = 32'768;
inline constexpr std::uint16_t kReservedStart = 0x8000;
/** @} */

/**
 * @brief Calcula la direccion del slot A/B de una cuenta.
 * @param account Indice de cuenta, menor que kMaxAccounts.
 * @param slot Indice de slot, menor que kSlotsPerAccount.
 * @return Direccion inicial del bloque de registro.
 */
constexpr std::uint16_t record_address(const std::size_t account,
                                       const std::size_t slot) {
    return static_cast<std::uint16_t>(
        kRecords + (account * kSlotsPerAccount + slot) * kBlockSize);
}

static_assert(record_address(kMaxAccounts - 1, 1) + kBlockSize == kUsedBytes);
static_assert(kUsedBytes <= Eeprom24lc512Pair::kCapacity);

}  // namespace eeprom_map

}  // namespace vault::storage
