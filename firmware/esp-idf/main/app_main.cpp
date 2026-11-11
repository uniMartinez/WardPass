/**
 * @file app_main.cpp
 * @brief Punto de entrada ESP-IDF del firmware del producto.
 * @ingroup product
 */

#include "esp_err.h"
#include "esp_log.h"
#include "nvs_flash.h"

#include "vault/product/product_controller.hpp"

namespace {
constexpr char kTag[] = "vault_main";
}

/**
 * Inicializa NVS y entrega el control al producto.
 *
 * Si NVS no puede abrirse, el arranque se detiene sin borrar datos.
 */
extern "C" void app_main(void) {
    const esp_err_t nvs_result = nvs_flash_init();
    if (nvs_result != ESP_OK) {
        ESP_LOGE(kTag, "NVS no disponible: %s", esp_err_to_name(nvs_result));
        return;
    }

    vault::product::ProductController controller;
    const esp_err_t result = controller.initialize();
    if (result != ESP_OK) {
        ESP_LOGE(kTag, "Autoprueba fallida: %s", esp_err_to_name(result));
        return;
    }
    controller.run();
}
