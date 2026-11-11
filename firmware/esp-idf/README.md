# Firmware WardPass para ESP32-S3

Este directorio contiene únicamente el código fuente y los archivos de
configuración necesarios para construir el firmware del producto. El objetivo
registrado en `dependencies.lock` es `esp32s3` con ESP-IDF 6.0.2.

## Contenido

- `main/`: punto de entrada de la aplicación.
- `components/`: componentes del producto.
- `components/test_support/`: reloj y mecanismos de inyección de fallos usados
  por componentes del producto; se conserva porque es una dependencia de
  compilación de `auth`, `biometric_store`, `fingerprint` y `storage`.
- `CMakeLists.txt`: definición raíz del proyecto ESP-IDF.
- `dependencies.lock`: versiones resueltas de ESP-IDF y TinyUSB.
- `partitions.csv`: tabla de particiones.
- `sdkconfig.defaults`: configuración reproducible del producto.

Esta copia no contiene aplicaciones de prueba, documentación generada, perfiles
alternos ni salidas de compilación. Las evidencias seleccionadas de las pruebas
están en `../../evidence/`.

## Configuración registrada

`sdkconfig.defaults` selecciona una flash de 4 MB, habilita PSRAM, usa la tabla
`partitions.csv`, configura USB HID y CDC, y habilita la microSD del producto por
SDSPI. No contiene opciones para programar eFuses irreversibles.

## Mapa GPIO del producto

El mapa se define en `components/board/include/vault/board/pins.hpp`:

- Encoder: GPIO1, GPIO2 y botón GPIO4.
- OLED y RTC por I2C0: SDA GPIO5 y SCL GPIO6.
- RTC: COT GPIO18 e INT GPIO17.
- EEPROM: SDA GPIO10, SCL GPIO11, WP principal GPIO12 y WP de respaldo GPIO9.
- LED RGB externo: rojo GPIO8, verde GPIO7 y azul GPIO13.
- microSD: MISO GPIO42, MOSI GPIO41, SCLK GPIO40 y CS GPIO39.
- USB nativo: GPIO19 y GPIO20.
- WS2812 integrado: GPIO21.
- FPM10A por UART1: TX GPIO43 y RX GPIO44.

## Construcción

Con ESP-IDF 6.0.2 instalado y activado:

```powershell
idf.py set-target esp32s3
idf.py build
```

La compilación genera `sdkconfig`, `sdkconfig.old`, `managed_components/` y
directorios `build*`; estos elementos son regenerables y están excluidos del
repositorio.
