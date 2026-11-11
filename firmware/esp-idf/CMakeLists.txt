cmake_minimum_required(VERSION 3.16)

set(IDF_TARGET "esp32s3" CACHE STRING "ESP-IDF target")
set(PROJECT_VER "1.1.0-zero-fpm10a-dev")
set(VAULT_ESP_IDF_BASELINE "v6.0.2" CACHE STRING "Documented ESP-IDF baseline")
# Construye main y sus dependencias transitivas. El código propio no inicializa
# radio, red ni actualización remota. ESP-IDF puede añadir componentes base que
# no se invocan como funciones del producto.
set(COMPONENTS main)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(password_vault_zero_fpm10a)

message(STATUS "Password vault ESP-IDF baseline: ${VAULT_ESP_IDF_BASELINE}")
