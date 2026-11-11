/**
 * @file crypto_service.hpp
 * @brief Fachada de primitivas criptograficas basada en PSA Crypto.
 * @ingroup authentication
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "esp_err.h"

namespace vault::crypto {

inline constexpr std::size_t kSha256Size = 32;
inline constexpr std::size_t kAes256KeySize = 32;
inline constexpr std::size_t kGcmNonceSize = 12;
inline constexpr std::size_t kGcmTagSize = 16;

/** @brief Observador opcional: solo etapa y estado PSA, sin entradas ni claves. */
struct CryptoOperationDiagnostic {
    const char* stage{"NO EJECUTADA"};
    bool psa_status_available{false};
    std::int32_t psa_status{};
};

/**
 * @brief Fachada sin estado para generacion, derivacion, hash y AEAD.
 *
 * @security Ninguna funcion conserva las claves suministradas. El llamador es
 * responsable de borrar entradas y salidas sensibles cuando dejan de usarse.
 */
class CryptoService final {
public:
    using Pbkdf2Observer = void (*)(void*, std::uint32_t, bool);
    // Observador opcional invocado en el llamador, nunca en la tarea PSA.
    void set_pbkdf2_observer(Pbkdf2Observer observer, void* context) {
        pbkdf2_observer_ = observer; pbkdf2_context_ = context;
    }

    /** @brief Inicializa el proveedor PSA Crypto. */
    [[nodiscard]] esp_err_t initialize();

    /** @brief Llena output con bytes obtenidos del generador criptografico. */
    [[nodiscard]] esp_err_t random(std::uint8_t* output,
                                   std::size_t output_size) const;

    /** @brief Calcula SHA-256 sobre un bloque contiguo. */
    [[nodiscard]] esp_err_t sha256(
        const std::uint8_t* data,
        std::size_t data_size,
        std::uint8_t output[kSha256Size]) const;

    /** @brief Deriva una clave mediante PBKDF2-HMAC-SHA256. */
    [[nodiscard]] esp_err_t pbkdf2_sha256(const std::uint8_t* password,
                                          std::size_t password_size,
                                          const std::uint8_t* salt,
                                          std::size_t salt_size,
                                          std::uint32_t iterations,
                                          std::uint8_t* output,
                                          std::size_t output_size,
                                          CryptoOperationDiagnostic* diagnostic = nullptr) const;

    /** @brief Expande un secreto mediante HKDF-SHA256. */
    [[nodiscard]] esp_err_t hkdf_sha256(const std::uint8_t* secret,
                                        std::size_t secret_size,
                                        const std::uint8_t* salt,
                                        std::size_t salt_size,
                                        const std::uint8_t* info,
                                        std::size_t info_size,
                                        std::uint8_t* output,
                                        std::size_t output_size,
                                        CryptoOperationDiagnostic* diagnostic = nullptr) const;

    /** @brief Calcula HMAC-SHA256. */
    [[nodiscard]] esp_err_t hmac_sha256(const std::uint8_t* key,
                                        std::size_t key_size,
                                        const std::uint8_t* data,
                                        std::size_t data_size,
                                        std::uint8_t output[kSha256Size]) const;

    /**
     * @brief Cifra y autentica con AES-256-GCM.
     * @post La salida contiene ciphertext seguido por la etiqueta GCM.
     */
    [[nodiscard]] esp_err_t aes256_gcm_encrypt(
        const std::uint8_t key[kAes256KeySize],
        const std::uint8_t nonce[kGcmNonceSize],
        const std::uint8_t* associated_data,
        std::size_t associated_data_size,
        const std::uint8_t* plaintext,
        std::size_t plaintext_size,
        std::uint8_t* ciphertext_and_tag,
        std::size_t output_capacity,
        std::size_t& output_size) const;

    /** @brief Autentica y descifra un ciphertext con etiqueta GCM contigua. */
    [[nodiscard]] esp_err_t aes256_gcm_decrypt(
        const std::uint8_t key[kAes256KeySize],
        const std::uint8_t nonce[kGcmNonceSize],
        const std::uint8_t* associated_data,
        std::size_t associated_data_size,
        const std::uint8_t* ciphertext_and_tag,
        std::size_t ciphertext_and_tag_size,
        std::uint8_t* plaintext,
        std::size_t plaintext_capacity,
        std::size_t& plaintext_size,
        CryptoOperationDiagnostic* diagnostic = nullptr) const;

    /** @brief Compara dos bloques sin salida temprana dependiente del contenido. */
    [[nodiscard]] static bool constant_time_equal(const std::uint8_t* left,
                                                  const std::uint8_t* right,
                                                  std::size_t size);
    /** @brief Sobrescribe un bloque sensible mediante una primitiva no optimizable. */
    static void secure_zero(void* data, std::size_t size);
private:
    Pbkdf2Observer pbkdf2_observer_{nullptr};
    void* pbkdf2_context_{nullptr};

};

}  // namespace vault::crypto
