/**
 * @file account_repository.hpp
 * @brief Repositorio cifrado y autenticado de cuentas sobre EEPROM A/B.
 * @ingroup repository
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"

#include "vault/crypto/crypto_service.hpp"
#include "vault/storage/eeprom24lc512.hpp"

namespace vault::repository {

/** @brief Datos de una cuenta una vez descifrados y autenticados. */
struct Account {
    std::array<char, 48> name{};
    std::array<char, 96> username{};
    std::array<char, 64> password{};
    std::array<char, 160> url{};
    std::array<char, 80> note{};
    std::uint64_t created_at{};
    std::uint64_t updated_at{};
};

static_assert(sizeof(Account) == 464);

/** @brief Disponibilidad, sincronizacion y politica de escritura observadas. */
struct RepositoryHealth {
    bool primary_present;
    bool backup_present;
    bool synchronized;
    bool degraded_write_confirmed;
};

/** @brief Evidencia de la ultima verificacion posterior a una escritura. */
struct RepositoryVerificationDiagnostic {
    bool available{false};
    bool before_valid{false};
    bool readback_unchanged{false};
    bool header_matches{false};
    bool all_ff{false};
    bool all_zero{false};
    bool decoded{false};
    std::uint16_t first_mismatch{0xFFFF};
};

/** @brief Copia y generacion elegidas para una instantanea autenticada. */
struct RepositorySnapshotSelection {
    std::uint64_t authenticated_generation{};
    vault::storage::EepromCopy source{
        vault::storage::EepromCopy::Primary};
};

/**
 * @brief Mantiene cuentas cifradas en registros A/B replicados en dos EEPROM.
 *
 * Los indices y registros se autentican antes de usarse. Una actualizacion
 * escribe y verifica datos nuevos antes de publicar el indice correspondiente.
 *
 * @security Las instancias Account contienen secretos en claro. El llamador
 * debe limitar su vida util y sobrescribirlas cuando dejen de ser necesarias.
 */
class AccountRepository final {
public:
    static constexpr std::size_t kMaxAccounts = vault::storage::eeprom_map::kMaxAccounts;

    AccountRepository(vault::storage::EepromPair& eeproms,
                      vault::crypto::CryptoService& crypto);
    ~AccountRepository();

    AccountRepository(const AccountRepository&) = delete;
    AccountRepository& operator=(const AccountRepository&) = delete;

    /**
     * @brief Crea un repositorio vacio en ambas EEPROM.
     * @param vault_key Clave maestra del repositorio.
     * @return `ESP_OK` si ambas copias quedan escritas y verificadas.
     * @pre Debe ejecutarse solo durante la configuracion inicial y con las dos
     *      memorias presentes.
     */
    [[nodiscard]] esp_err_t format_new(
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize]);

    /**
     * @brief Autentica los indices, elige la generacion valida y monta la boveda.
     * @param vault_key Clave necesaria para derivar las claves internas.
     * @return `ESP_OK` si existe una generacion autenticada utilizable.
     * @warning Un fallo de autenticacion no provoca formateo automatico.
     */
    [[nodiscard]] esp_err_t mount(
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize]);

    /** @brief Borra las claves de sesion y deja el repositorio desmontado. */
    void unmount();

    [[nodiscard]] bool mounted() const;
    /** Authenticated mounted index metadata, without exporting accounts or keys. */
    [[nodiscard]] std::uint64_t generation() const { return mounted_ ? index_.generation : 0; }
    [[nodiscard]] std::uint32_t occupied_mask() const { return mounted_ ? index_.occupied_slots : 0; }
    [[nodiscard]] std::size_t count() const;
    [[nodiscard]] bool occupied(std::size_t account_index) const;
    [[nodiscard]] RepositoryHealth health() const;
    /** @return Copias verificadas y reparadas en el ultimo mount, mascara P=1 R=2. */
    [[nodiscard]] std::uint8_t last_mount_repairs() const { return mount_repairs_; }
    [[nodiscard]] RepositoryVerificationDiagnostic
    last_verification_diagnostic() const;

    /**
     * @brief Autoriza escrituras degradadas hasta el siguiente cambio de salud.
     * @return `ESP_OK` si hay exactamente una EEPROM utilizable.
     * @pre El llamador debe haber obtenido una confirmacion local reciente.
     */
    [[nodiscard]] esp_err_t confirm_degraded_writes();

    /**
     * @brief Lee, autentica y descifra una cuenta ocupada.
     * @param account_index Indice logico de la cuenta.
     * @param[out] account Cuenta descifrada.
     * @return `ESP_OK` si el registro activo autentica correctamente.
     */
    [[nodiscard]] esp_err_t read(std::size_t account_index,
                                 Account& account) const;

    /**
     * @brief Cifra y publica una version nueva de una cuenta.
     * @param account_index Indice logico que se debe actualizar.
     * @param account Datos en claro que se deben almacenar.
     * @return `ESP_OK` si las copias requeridas quedan verificadas.
     */
    [[nodiscard]] esp_err_t write(std::size_t account_index,
                                  const Account& account);

    /**
     * @brief Publica una generacion donde la cuenta queda desocupada.
     * @param account_index Indice logico que se debe borrar.
     * @return `ESP_OK` si el indice nuevo queda confirmado.
     */
    [[nodiscard]] esp_err_t erase(std::size_t account_index);

    [[nodiscard]] esp_err_t export_all(
        std::array<Account, kMaxAccounts>& accounts,
        std::uint32_t& occupied_mask) const;
    [[nodiscard]] esp_err_t replace_all(
        const std::array<Account, kMaxAccounts>& accounts,
        std::uint32_t occupied_mask);

    /**
     * @brief Exporta una imagen autenticada completa de 65536 bytes.
     * @param[out] output Imagen seleccionada.
     * @param output_capacity Capacidad del buffer de salida.
     * @param[out] comparison_buffer Buffer independiente para comparar copias.
     * @param comparison_capacity Capacidad del buffer de comparacion.
     * @param[out] selection Copia y generacion autenticada seleccionadas.
     * @return `ESP_OK` si el indice y todos los registros activos autentican.
     * @warning Dos imagenes diferentes con la misma generacion se rechazan.
     */
    [[nodiscard]] esp_err_t export_authenticated_snapshot(
        std::uint8_t* output,
        std::size_t output_capacity,
        std::uint8_t* comparison_buffer,
        std::size_t comparison_capacity,
        RepositorySnapshotSelection& selection) const;

    /**
     * @brief Restaura una imagen externa despues de autenticarla por completo.
     * @param image Imagen exacta de una EEPROM.
     * @param image_size Longitud de la imagen, 65536 bytes.
     * @param vault_key Clave que autentica indices y registros.
     * @param[out] verification_block Buffer para releer cada bloque escrito.
     * @param verification_block_capacity Capacidad minima de 512 bytes.
     * @return `ESP_OK` si ambas EEPROM quedan restauradas y verificadas.
     * @pre El repositorio debe estar desmontado y ambas EEPROM presentes.
     */
    [[nodiscard]] esp_err_t restore_authenticated_snapshot(
        const std::uint8_t* image,
        std::size_t image_size,
        const std::uint8_t vault_key[vault::crypto::kAes256KeySize],
        std::uint8_t* verification_block,
        std::size_t verification_block_capacity);

    [[nodiscard]] const char* last_restore_stage() const {
        return restore_stage_;
    }

private:
    struct IndexState {
        std::uint64_t generation{};
        std::uint32_t active_slots{};
        std::uint32_t occupied_slots{};
        std::array<std::uint64_t, kMaxAccounts> record_generations{};
        std::uint8_t account_count{};
    };

    struct SelectedIndex {
        bool valid{false};
        vault::storage::EepromCopy source{vault::storage::EepromCopy::Primary};
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize> raw{};
        IndexState state{};
    };

    [[nodiscard]] esp_err_t load_key(
        const std::uint8_t key[vault::crypto::kAes256KeySize]);
    [[nodiscard]] esp_err_t select_latest_index(SelectedIndex& selected) const;
    [[nodiscard]] bool verify_and_decode_index(
        const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw,
        IndexState& state) const;
    [[nodiscard]] esp_err_t encode_index(
        const IndexState& state,
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) const;
    [[nodiscard]] esp_err_t write_verified_index(
        vault::storage::EepromCopy copy,
        const IndexState& state,
        const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw);
    [[nodiscard]] esp_err_t write_verified_record(
        vault::storage::EepromCopy copy,
        std::size_t account_index,
        std::size_t slot,
        const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw);
    [[nodiscard]] esp_err_t make_record(
        std::size_t account_index,
        std::size_t slot,
        std::uint64_t generation,
        const Account& account,
        std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw) const;
    [[nodiscard]] esp_err_t open_record(
        const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw,
        std::size_t expected_account,
        std::uint64_t expected_generation,
        Account& account) const;
    [[nodiscard]] esp_err_t commit_index(
        const IndexState& state,
        const std::array<std::uint8_t, vault::storage::eeprom_map::kBlockSize>& raw);
    [[nodiscard]] esp_err_t repair_stale_copies(const SelectedIndex& selected);
    [[nodiscard]] esp_err_t synchronize_copy(
        vault::storage::EepromCopy target,
        vault::storage::EepromCopy source,
        const SelectedIndex& selected);
    [[nodiscard]] esp_err_t best_generation_for_copy(
        vault::storage::EepromCopy copy,
        std::uint64_t& generation) const;
    [[nodiscard]] esp_err_t validate_snapshot_image(
        const std::uint8_t* image,
        std::size_t image_size,
        std::uint64_t& generation) const;
    [[nodiscard]] bool writes_allowed() const;

    vault::storage::EepromPair& eeproms_;
    vault::crypto::CryptoService& crypto_;
    std::array<std::uint8_t, vault::crypto::kAes256KeySize> vault_key_{};
    std::array<std::uint8_t, vault::crypto::kSha256Size> index_key_{};
    IndexState index_{};
    bool mounted_{false};
    std::uint8_t mount_repairs_{};
    bool synchronized_{false};
    bool degraded_write_confirmed_{false};
    RepositoryVerificationDiagnostic verification_diagnostic_{};
    const char* restore_stage_{"NO EJECUTADA"};
};

}  // namespace vault::repository
