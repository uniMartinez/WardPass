/**
 * @file crypto_service.cpp
 * @brief Adaptador de primitivas criptograficas de ESP-IDF y Mbed TLS.
 * @details Centraliza validacion de longitudes, comparacion en tiempo constante
 * y borrado explicito de buffers para los demas componentes.
 */
#include "vault/crypto/crypto_service.hpp"

#include <cstring>

#include "esp_random.h"
#include "psa/crypto.h"
#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#endif

namespace vault::crypto {
namespace {

void diagnostic_stage(CryptoOperationDiagnostic* diagnostic, const char* stage) {
    if (diagnostic != nullptr) diagnostic->stage = stage;
}

void diagnostic_status(CryptoOperationDiagnostic* diagnostic,
                       const psa_status_t status) {
    if (diagnostic == nullptr) return;
    diagnostic->psa_status_available = true;
    diagnostic->psa_status = static_cast<std::int32_t>(status);
}

esp_err_t psa_to_esp(const psa_status_t status) {
    if (status == PSA_SUCCESS) {
        return ESP_OK;
    }
    if (status == PSA_ERROR_INVALID_ARGUMENT) {
        return ESP_ERR_INVALID_ARG;
    }
    if (status == PSA_ERROR_NOT_PERMITTED || status == PSA_ERROR_INVALID_SIGNATURE) {
        return ESP_ERR_INVALID_STATE;
    }
    if (status == PSA_ERROR_INSUFFICIENT_MEMORY) {
        return ESP_ERR_NO_MEM;
    }
    if (status == PSA_ERROR_BUFFER_TOO_SMALL) {
        return ESP_ERR_INVALID_SIZE;
    }
    return ESP_FAIL;
}

/* COMMENTARY-BEGIN: FUNCTION
 ****************************************************************************
 * Función: esp_err_t import_key(const std::uint8_t* key,
 *          const std::size_t key_size, const psa_key_type_t type,
 *          const psa_algorithm_t algorithm, const psa_key_usage_t usage,
 *          mbedtls_svc_key_id_t& key_id)
 * Retorno: Devuelve un valor `esp_err_t` según el resultado de la
 *          importación de la clave.
 * Parámetros: key: const std::uint8_t*. Apunta a los bytes de la clave que
 *                  se importará.
 *             key_size: const std::size_t. Indica el tamaño de la clave en
 *                       bytes.
 *             type: const psa_key_type_t. Define el tipo de clave PSA.
 *             algorithm: const psa_algorithm_t. Define el algoritmo permitido
 *                        para la clave.
 *             usage: const psa_key_usage_t. Define los usos permitidos de la
 *                    clave.
 *             key_id: mbedtls_svc_key_id_t&. Recibe el identificador asignado
 *                     a la clave importada.
 * Autor original: No identificado en el archivo fuente.
 * Fecha original: No documentada en el archivo fuente.
 * Descripción: Configura los atributos PSA de la clave, importa su material,
 *              restablece la estructura de atributos y convierte el estado
 *              obtenido a un código de error de ESP-IDF.
 * Notas: Procesa material sensible. El llamador debe proporcionar un búfer
 *        válido y proteger la clave y su identificador durante su ciclo de
 *        vida.
 ****************************************************************************
 * COMMENTARY-END
 */
esp_err_t import_key(const std::uint8_t* key,
                     const std::size_t key_size,
                     const psa_key_type_t type,
                     const psa_algorithm_t algorithm,
                     const psa_key_usage_t usage,
                     mbedtls_svc_key_id_t& key_id,
                     CryptoOperationDiagnostic* diagnostic = nullptr) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, type);
    psa_set_key_bits(&attributes, key_size * 8);
    psa_set_key_algorithm(&attributes, algorithm);
    psa_set_key_usage_flags(&attributes, usage);
    const psa_status_t status = psa_import_key(&attributes, key, key_size, &key_id);
    diagnostic_status(diagnostic, status);
    psa_reset_key_attributes(&attributes);
    return psa_to_esp(status);
}

}  // namespace

esp_err_t CryptoService::initialize() {
    return psa_to_esp(psa_crypto_init());
}

esp_err_t CryptoService::random(std::uint8_t* output,
                                const std::size_t output_size) const {
    if (output == nullptr && output_size != 0) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_fill_random(output, output_size);
    return ESP_OK;
}

esp_err_t CryptoService::sha256(
    const std::uint8_t* data,
    const std::size_t data_size,
    std::uint8_t output[kSha256Size]) const {
    if (output == nullptr || (data == nullptr && data_size != 0)) {
        return ESP_ERR_INVALID_ARG;
    }

    std::size_t hash_size = 0;
    const psa_status_t status = psa_hash_compute(PSA_ALG_SHA_256,
                                                  data,
                                                  data_size,
                                                  output,
                                                  kSha256Size,
                                                  &hash_size);
    if (status != PSA_SUCCESS || hash_size != kSha256Size) {
        secure_zero(output, kSha256Size);
        return psa_to_esp(status == PSA_SUCCESS ? PSA_ERROR_GENERIC_ERROR
                                                : status);
    }
    return ESP_OK;
}

static esp_err_t pbkdf2_direct(const std::uint8_t* password,
                                       const std::size_t password_size,
                                       const std::uint8_t* salt,
                                       const std::size_t salt_size,
                                       const std::uint32_t iterations,
                                       std::uint8_t* output,
                                       const std::size_t output_size,
                                       CryptoOperationDiagnostic* diagnostic) {
    if (diagnostic != nullptr) *diagnostic = {};
    diagnostic_stage(diagnostic, "PBKDF2 ARGUMENTOS");
    if ((password == nullptr && password_size != 0) || salt == nullptr ||
        output == nullptr || iterations == 0 || output_size == 0) {
        return ESP_ERR_INVALID_ARG;
    }

    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    diagnostic_stage(diagnostic, "PBKDF2 CONFIGURAR");
    psa_status_t status = psa_key_derivation_setup(
        &operation, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "PBKDF2 COSTE");
        status = psa_key_derivation_input_integer(
            &operation, PSA_KEY_DERIVATION_INPUT_COST, iterations);
    }
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "PBKDF2 SAL");
        status = psa_key_derivation_input_bytes(
            &operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_size);
    }
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "PBKDF2 CLAVE");
        status = psa_key_derivation_input_bytes(
            &operation,
            PSA_KEY_DERIVATION_INPUT_PASSWORD,
            password,
            password_size);
    }
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "PBKDF2 SALIDA");
        status = psa_key_derivation_output_bytes(&operation, output, output_size);
    }
    const psa_status_t abort_status = psa_key_derivation_abort(&operation);
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "PBKDF2 CERRAR");
        status = abort_status;
    }
    diagnostic_status(diagnostic, status);
    if (status == PSA_SUCCESS) diagnostic_stage(diagnostic, "COMPLETA");
    return psa_to_esp(status);
}

// El bucle PSA sigue siendo el del SDK. En ESP32 se ejecuta a prioridad
// baja: el llamador abre breves ventanas de prioridad idle para atender
// los watchdogs sin cambiar el bucle criptografico ni desactivar su vigilancia.
// No se mata una tarea criptografica para cancelar una operacion en curso.
esp_err_t CryptoService::pbkdf2_sha256(
    const std::uint8_t* password, std::size_t password_size,
    const std::uint8_t* salt, std::size_t salt_size, std::uint32_t iterations,
    std::uint8_t* output, std::size_t output_size,
    CryptoOperationDiagnostic* diagnostic) const {
    if (pbkdf2_observer_) pbkdf2_observer_(pbkdf2_context_, iterations, true);
    struct Finish {
        Pbkdf2Observer observer; void* context; std::uint32_t iterations;
        ~Finish() { if (observer) observer(context, iterations, false); }
    } finish{pbkdf2_observer_, pbkdf2_context_, iterations};
#ifdef ESP_PLATFORM
    struct Request {
        const std::uint8_t* password; std::size_t password_size;
        const std::uint8_t* salt; std::size_t salt_size; std::uint32_t iterations;
        std::uint8_t* output; std::size_t output_size;
        CryptoOperationDiagnostic* diagnostic;
        SemaphoreHandle_t done; esp_err_t result;
    } request{password, password_size, salt, salt_size, iterations, output,
              output_size, diagnostic, xSemaphoreCreateBinary(), ESP_FAIL};
    if (request.done == nullptr) return ESP_ERR_NO_MEM;
    const auto worker = [](void* argument) {
        auto* r = static_cast<Request*>(argument);
        r->result = pbkdf2_direct(r->password, r->password_size, r->salt,
            r->salt_size, r->iterations, r->output, r->output_size, r->diagnostic);
        xSemaphoreGive(r->done);
        vTaskSuspend(nullptr); // El llamador libera la tarea. No volver a tocar r.
    };
    TaskHandle_t task = nullptr;
    if (xTaskCreatePinnedToCore(worker, "pbkdf2", 8192, &request,
            tskIDLE_PRIORITY + 1, &task, portNUM_PROCESSORS - 1) != pdPASS) {
        vSemaphoreDelete(request.done);
        return ESP_ERR_NO_MEM;
    }
    while (xSemaphoreTake(request.done, pdMS_TO_TICKS(1000)) != pdTRUE) {
        // FreeRTOS del SDK no hace yield desde idle. Dar dos ticks al idle
        // del nucleo de calculo; la tarea sigue existiendo aunque ya termine.
        vTaskPrioritySet(task, tskIDLE_PRIORITY);
        vTaskDelay(2);
        vTaskPrioritySet(task, tskIDLE_PRIORITY + 1);
    }
    vTaskDelete(task);
    vSemaphoreDelete(request.done);
    return request.result;
#else
    return pbkdf2_direct(password, password_size, salt, salt_size, iterations,
                         output, output_size, diagnostic);
#endif
}

esp_err_t CryptoService::hkdf_sha256(const std::uint8_t* secret,
                                     const std::size_t secret_size,
                                     const std::uint8_t* salt,
                                     const std::size_t salt_size,
                                     const std::uint8_t* info,
                                     const std::size_t info_size,
                                     std::uint8_t* output,
                                     const std::size_t output_size,
                                     CryptoOperationDiagnostic* diagnostic) const {
    if (diagnostic != nullptr) *diagnostic = {};
    diagnostic_stage(diagnostic, "HKDF ARGUMENTOS");
    if (secret == nullptr || output == nullptr || output_size == 0 ||
        (salt == nullptr && salt_size != 0) || (info == nullptr && info_size != 0)) {
        return ESP_ERR_INVALID_ARG;
    }

    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    diagnostic_stage(diagnostic, "HKDF CONFIGURAR");
    psa_status_t status = psa_key_derivation_setup(
        &operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (status == PSA_SUCCESS && salt_size != 0) {
        diagnostic_stage(diagnostic, "HKDF SAL");
        status = psa_key_derivation_input_bytes(
            &operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_size);
    }
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "HKDF SECRETO");
        status = psa_key_derivation_input_bytes(
            &operation, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secret_size);
    }
    if (status == PSA_SUCCESS && info_size != 0) {
        diagnostic_stage(diagnostic, "HKDF CONTEXTO");
        status = psa_key_derivation_input_bytes(
            &operation, PSA_KEY_DERIVATION_INPUT_INFO, info, info_size);
    }
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "HKDF SALIDA");
        status = psa_key_derivation_output_bytes(&operation, output, output_size);
    }
    const psa_status_t abort_status = psa_key_derivation_abort(&operation);
    if (status == PSA_SUCCESS) {
        diagnostic_stage(diagnostic, "HKDF CERRAR");
        status = abort_status;
    }
    diagnostic_status(diagnostic, status);
    if (status == PSA_SUCCESS) diagnostic_stage(diagnostic, "COMPLETA");
    return psa_to_esp(status);
}

esp_err_t CryptoService::hmac_sha256(const std::uint8_t* key,
                                     const std::size_t key_size,
                                     const std::uint8_t* data,
                                     const std::size_t data_size,
                                     std::uint8_t output[kSha256Size]) const {
    if (key == nullptr || output == nullptr || (data == nullptr && data_size != 0)) {
        return ESP_ERR_INVALID_ARG;
    }

    constexpr psa_algorithm_t algorithm = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    esp_err_t result = import_key(key,
                                  key_size,
                                  PSA_KEY_TYPE_HMAC,
                                  algorithm,
                                  PSA_KEY_USAGE_SIGN_MESSAGE,
                                  key_id);
    if (result != ESP_OK) {
        return result;
    }

    std::size_t mac_size = 0;
    const psa_status_t status = psa_mac_compute(
        key_id, algorithm, data, data_size, output, kSha256Size, &mac_size);
    psa_destroy_key(key_id);
    if (status != PSA_SUCCESS || mac_size != kSha256Size) {
        secure_zero(output, kSha256Size);
        return psa_to_esp(status == PSA_SUCCESS ? PSA_ERROR_GENERIC_ERROR : status);
    }
    return ESP_OK;
}

esp_err_t CryptoService::aes256_gcm_encrypt(
    const std::uint8_t key[kAes256KeySize],
    const std::uint8_t nonce[kGcmNonceSize],
    const std::uint8_t* associated_data,
    const std::size_t associated_data_size,
    const std::uint8_t* plaintext,
    const std::size_t plaintext_size,
    std::uint8_t* ciphertext_and_tag,
    const std::size_t output_capacity,
    std::size_t& output_size) const {
    if (key == nullptr || nonce == nullptr || ciphertext_and_tag == nullptr ||
        (associated_data == nullptr && associated_data_size != 0) ||
        (plaintext == nullptr && plaintext_size != 0) ||
        output_capacity < plaintext_size + kGcmTagSize) {
        return ESP_ERR_INVALID_ARG;
    }

    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    esp_err_t result = import_key(key,
                                  kAes256KeySize,
                                  PSA_KEY_TYPE_AES,
                                  PSA_ALG_GCM,
                                  PSA_KEY_USAGE_ENCRYPT,
                                  key_id);
    if (result != ESP_OK) {
        return result;
    }
    const psa_status_t status = psa_aead_encrypt(key_id,
                                                 PSA_ALG_GCM,
                                                 nonce,
                                                 kGcmNonceSize,
                                                 associated_data,
                                                 associated_data_size,
                                                 plaintext,
                                                 plaintext_size,
                                                 ciphertext_and_tag,
                                                 output_capacity,
                                                 &output_size);
    psa_destroy_key(key_id);
    return psa_to_esp(status);
}

esp_err_t CryptoService::aes256_gcm_decrypt(
    const std::uint8_t key[kAes256KeySize],
    const std::uint8_t nonce[kGcmNonceSize],
    const std::uint8_t* associated_data,
    const std::size_t associated_data_size,
    const std::uint8_t* ciphertext_and_tag,
    const std::size_t ciphertext_and_tag_size,
    std::uint8_t* plaintext,
    const std::size_t plaintext_capacity,
    std::size_t& plaintext_size,
    CryptoOperationDiagnostic* diagnostic) const {
    if (diagnostic != nullptr) *diagnostic = {};
    diagnostic_stage(diagnostic, "GCM ARGUMENTOS");
    if (key == nullptr || nonce == nullptr || ciphertext_and_tag == nullptr ||
        plaintext == nullptr || ciphertext_and_tag_size < kGcmTagSize ||
        (associated_data == nullptr && associated_data_size != 0)) {
        return ESP_ERR_INVALID_ARG;
    }

    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    diagnostic_stage(diagnostic, "GCM IMPORTAR CLAVE");
    esp_err_t result = import_key(key,
                                  kAes256KeySize,
                                  PSA_KEY_TYPE_AES,
                                  PSA_ALG_GCM,
                                  PSA_KEY_USAGE_DECRYPT,
                                  key_id, diagnostic);
    if (result != ESP_OK) {
        return result;
    }
    diagnostic_stage(diagnostic, "GCM AUTENTICAR");
    const psa_status_t status = psa_aead_decrypt(key_id,
                                                 PSA_ALG_GCM,
                                                 nonce,
                                                 kGcmNonceSize,
                                                 associated_data,
                                                 associated_data_size,
                                                 ciphertext_and_tag,
                                                 ciphertext_and_tag_size,
                                                 plaintext,
                                                 plaintext_capacity,
                                                 &plaintext_size);
    diagnostic_status(diagnostic, status);
    if (status == PSA_SUCCESS) diagnostic_stage(diagnostic, "COMPLETA");
    psa_destroy_key(key_id);
    return psa_to_esp(status);
}

bool CryptoService::constant_time_equal(const std::uint8_t* left,
                                        const std::uint8_t* right,
                                        const std::size_t size) {
    if (left == nullptr || right == nullptr) {
        return false;
    }
    std::uint8_t difference = 0;
    for (std::size_t index = 0; index < size; ++index) {
        difference |= static_cast<std::uint8_t>(left[index] ^ right[index]);
    }
    return difference == 0;
}

void CryptoService::secure_zero(void* data, const std::size_t size) {
    if (data == nullptr) {
        return;
    }
    volatile auto* bytes = static_cast<volatile std::uint8_t*>(data);
    for (std::size_t index = 0; index < size; ++index) {
        bytes[index] = 0;
    }
}

}  // namespace vault::crypto
