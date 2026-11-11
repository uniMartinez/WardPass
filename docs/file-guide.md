# Guía por archivo

Los archivos `.hpp` publican contratos y tipos. Los `.cpp` contienen la
implementación. Cada `CMakeLists.txt` declara fuentes y dependencias del
componente. Los `Kconfig` exponen decisiones que deben formar parte del perfil.

## Raíz del firmware

| Archivo | Función |
|---|---|
| `CMakeLists.txt` | Fija ESP32-S3, versión `1.1.0-zero-fpm10a-dev`, línea base IDF 6.0.2 y construcción desde `main`. |
| `sdkconfig.defaults` | Perfil de 4 MB Flash, PSRAM Quad, USB HID/CDC y FPM10A. |
| `main/app_main.cpp` | Inicializa NVS y entrega el control al producto. |
| `main/CMakeLists.txt` | Une `main` con el componente `product`. |

## Aplicación y coordinación

| Archivo | Función |
|---|---|
| `components/product/product_controller.cpp` | Implementa autoprueba, configuración, menús, autenticación, recuperación, USB y bloqueo. |
| `components/product/.../product_controller.hpp` | Declara etapas persistentes y servicios que forman el producto. |
| `components/app/app_controller.cpp` | Controlador de la máquina de estados de bajo nivel conservada del firmware base. |
| `components/app/state_machine.cpp` | Valida transiciones de estados operativos. |
| `components/app/event_queue.cpp` | Cola FreeRTOS para eventos locales. |
| `components/domain/.../event.hpp` | Tipos de eventos compartidos sin depender de drivers. |
| `components/editor/text_editor.cpp` | Estado puro de vistas, modos y carruseles de entrada de texto. |
| `components/editor/.../text_editor.hpp` | Contrato de selección de caracteres y acciones. |

## Hardware local

| Archivo | Función |
|---|---|
| `components/board/.../pins.hpp` | Fuente única de asignación GPIO y SKU. |
| `components/ui/ssd1306_display.cpp` | Inicializa I2C0, detecta `0x3C`/`0x3D`, compone `UiFrame` y envía el framebuffer al SSD1306. |
| `components/ui/log_display.cpp` | Implementación de diagnóstico filtrado del contrato de pantalla dinámica. |
| `components/ui/.../display.hpp` | Interfaz común con `render_frame()` y adaptadores heredados. |
| `components/ui/.../frame.hpp` | Modelo visual efímero, tipos de pie, iconos y alineación. |
| `components/ui/.../renderer.hpp` | Framebuffer de 512 bytes, primitivas públicas y renderer. |
| `components/ui/ui_primitives.cpp` | Píxeles, líneas y rectángulos con recorte y orden de páginas. |
| `components/ui/ui_font.cpp` | Fuente bitmap de ancho 5; minúsculas y símbolos de 7 filas, mayúsculas y dígitos de 6. |
| `components/ui/ui_icons.cpp` | Huella, bloqueo, advertencia, confirmación, USB y spinner. |
| `components/ui/ui_components.cpp` | Cabecera, dos filas, selección y modalidades de pie. |
| `components/ui/ui_animation.cpp` | Fases y progreso por marca de tiempo, sin espera bloqueante. |
| `components/encoder/button_gesture.cpp` | Clasifica clic pendiente, doble clic y pulsación larga sin depender de GPIO. |
| `components/encoder/encoder_input.cpp` | Interrupciones, debounce, cuadratura y temporizador de 300 ms para 1X/2X. |
| `components/encoder/.../encoder_input.hpp` | Eventos y API de entrada. |
| `components/led/status_led.cpp` | Controla el LED RGB externo según el estado. |
| `components/led/.../status_led.hpp` | Estados rojo, azul, verde y apagado. |

## Huella FPM10A

| Archivo | Función |
|---|---|
| `components/fingerprint/fpm10a.cpp` | Serializa comandos, valida ACK, prueba baudios, protege la contraseña del sensor y gestiona el slot 0. |
| `components/fingerprint/.../fpm10a.hpp` | API de inicialización, enrolamiento, coincidencia, borrado y resultado estructurado. |
| `components/fingerprint/Kconfig` | Baud preferido y timeout por comando. |
| `components/fingerprint/CMakeLists.txt` | Registra UART, NVS, temporizador y dependencias. |

## Persistencia y bóveda

| Archivo | Función |
|---|---|
| `components/storage/eeprom24lc512.cpp` | Controlador de las dos memorias, WP, páginas de 128 bytes y ACK polling. |
| `components/storage/.../eeprom24lc512.hpp` | Capacidad, direcciones, salud y mapa de 32 KiB usados. |
| `components/vault/account_repository.cpp` | Índices A/B, AES-GCM, slots, réplica, reparación y operaciones de cuenta. |
| `components/vault/.../account_repository.hpp` | Contrato del repositorio y estructura de cuenta. |
| `components/vault/password_generator.cpp` | Genera contraseñas ASCII con longitud seleccionada. |
| `components/vault/.../password_generator.hpp` | Límites de generación y API. |

## Autenticación y criptografía

| Archivo | Función |
|---|---|
| `components/crypto/crypto_service.cpp` | PBKDF2, HKDF, HMAC, AES-GCM, RNG, comparación constante y borrado. |
| `components/crypto/.../crypto_service.hpp` | Tamaños criptográficos y contrato. |
| `components/auth/authentication_service.cpp` | Registro maestro, calibración PBKDF2, dos coincidencias, sesión y bloqueos. |
| `components/auth/.../authentication_service.hpp` | Estados y API de autenticación. |
| `components/auth/Kconfig` | Selecciona secreto NVS de desarrollo o HMAC eFuse de producción. |
| `components/test_support/.../clock.hpp` | Reloj monotónico compartido por autenticación y pruebas de fallos. |
| `components/test_support/fault_injection.cpp` | Puntos de fallo inactivos cuando `CONFIG_VAULT_TEST_HOOKS` está deshabilitado. |

## USB, respaldo y auditoría

| Archivo | Función |
|---|---|
| `components/vault_usb/usb_composite.cpp` | Descriptores HID/CDC, mapas de teclado y transporte generico. CDC no ofrece respaldo de cuentas. |
| `components/vault_usb/.../usb_composite.hpp` | API de conexión, tipeo y transferencia. |
| `components/vault_usb/idf_component.yml` | Dependencia administrada `esp_tinyusb`. |
| `components/recovery_backup/recovery_backup_store.cpp` | Sincronizacion explicita y seleccion A/B del respaldo RAW de microSD. |
| `components/recovery_backup/recovery_restore_service.cpp` | Recuperacion autenticada del respaldo RAW y restauracion de EEPROM en equipo sin configurar. |
| `components/audit/audit_log.cpp` | Guarda eventos y códigos filtrados sin incluir secretos. |
| `components/audit/.../audit_log.hpp` | Catálogo de eventos, incluido reinicio biométrico. |

Los componentes administrados se descargan al compilar y no forman parte del
código propio explicado en esta guía.
