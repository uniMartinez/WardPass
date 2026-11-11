# WardPass

WardPass es un prototipo físico de gestor de contraseñas basado en una
Waveshare ESP32-S3-Zero. El proyecto reúne firmware, diseños electrónicos,
recursos de interfaz, documentación técnica y las evidencias relacionadas con
las pruebas presentadas en el documento de grado.

El dispositivo utiliza autenticación mediante contraseña maestra y sensor de
huella FPM10A. Las cuentas se almacenan cifradas en dos memorias EEPROM
24LC512, mientras que una microSD conserva el respaldo RAW utilizado por el
flujo de recuperación. La interacción local se realiza mediante una pantalla
OLED, un encoder y un LED RGB. Las credenciales ficticias de ensayo pueden
enviarse al computador mediante USB HID.

## Versión

La versión inicial del repositorio es `v1.0.0`. Esta entrega corresponde al
prototipo y a las evidencias seleccionadas para su evaluación.

## Componentes principales

- Waveshare ESP32-S3-Zero con 4 MB de Flash y 2 MB de PSRAM.
- Sensor de huella FPM10A conectado por UART.
- Dos memorias EEPROM 24LC512 para las réplicas de la bóveda.
- Pantalla OLED SSD1306 de 128 x 32 píxeles.
- Encoder rotatorio con pulsador y LED RGB de estado.
- Reloj PCF8563 para las referencias temporales y los bloqueos persistentes.
- MicroSD para respaldo y restauración mediante un área RAW.
- USB compuesto HID y CDC.

El firmware administra hasta 31 cuentas y utiliza PBKDF2-HMAC-SHA256,
HKDF-SHA256 y AES-256-GCM en los flujos documentados de derivación, separación
de claves y cifrado autenticado.

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `firmware/esp-idf/` | Código fuente y configuración reproducible del firmware. |
| `firmware/esp-idf/main/` | Punto de entrada de la aplicación. |
| `firmware/esp-idf/components/` | Componentes propios de interfaz, autenticación, almacenamiento, USB y recuperación. |
| `pcb/` | Proyectos KiCad, huellas, modelos 3D y dependencias de las placas. |
| `ui/` | Recursos editables y guía visual de la interfaz. |
| `docs/` | Arquitectura, requisitos, hardware, seguridad y decisiones técnicas. |
| `docs/testing/` | Descripción y trazabilidad de las pruebas conservadas. |
| `evidence/` | Resultados y evidencias relacionados con el documento de grado. |

La relación entre las pruebas, las secciones del documento y los archivos de
evidencia se encuentra en
[docs/testing/traceability.csv](docs/testing/traceability.csv).

## Entorno del firmware

El firmware utiliza:

- ESP-IDF 6.0.2.
- Objetivo `esp32s3`.
- CMake 3.16 o posterior.
- C++17.
- `espressif/esp_tinyusb` 2.2.1.
- `espressif/tinyusb` 0.21.0~1.

Las versiones administradas se registran en
[`firmware/esp-idf/dependencies.lock`](firmware/esp-idf/dependencies.lock). La
configuración reproducible del proyecto está en
[`firmware/esp-idf/sdkconfig.defaults`](firmware/esp-idf/sdkconfig.defaults).
No se utiliza `platformio.ini`; el proyecto se compila directamente con
ESP-IDF.

### Compilación

Con ESP-IDF 6.0.2 configurado en el entorno:

```text
cd firmware/esp-idf
idf.py set-target esp32s3
idf.py build
```

Los componentes administrados se descargan mediante el gestor de componentes
de ESP-IDF y no se conservan dentro del repositorio. El directorio `build/`, el
archivo `sdkconfig` generado y las configuraciones locales están excluidos por
`.gitignore`.

## Hardware e interfaz

Los proyectos de las placas y sus recursos asociados están en `pcb/`. Para
consultarlos se requiere una versión de KiCad compatible con los formatos
conservados. Los archivos `.kicad_dru` contienen las reglas personalizadas de
comprobación de cada placa.

Los recursos editables de la interfaz se encuentran en `ui/`. La descripción
de la retícula, los estados, las animaciones y los componentes visuales está en
[`docs/ui/`](docs/ui/).

## Pruebas y evidencias

La copia conserva los conjuntos relacionados con el documento de grado:

- Tarea 6.1: resultados finales de las pruebas de software.
- Tarea 6.2: mediciones y pruebas individuales de hardware.
- Tarea 6.3: incidencias vinculadas con las pruebas y su cierre verificable.
- Actividad 7: pruebas de integración IT-01 a IT-08.
- Tarea 7.2: resultados individuales de las pruebas de integración.

La navegación por estos conjuntos se describe en
[`docs/testing/README.md`](docs/testing/README.md). Los archivos
`evidence/ACTIVITY_6_MANIFEST.json` y
`evidence/NORMALIZATION_MANIFEST.json` permiten comprobar la integridad de las
evidencias conservadas y normalizadas.

Las capturas `.sr` pueden revisarse con PulseView. Los archivos JSON, CSV, PNG
y Markdown contienen los resultados estructurados, las tablas, las figuras y
las observaciones directas correspondientes.

## Documentación técnica

- [Requisitos](docs/requirements.md)
- [Arquitectura](docs/architecture.md)
- [Hardware y asignación GPIO](docs/hardware.md)
- [Mapa de memoria](docs/memory-map.md)
- [Seguridad y amenazas](docs/security-threats.md)
- [Guía por archivo](docs/file-guide.md)
- [Recorrido del código](docs/code-walkthrough.md)
- [Decisiones técnicas](docs/decisions/)
- [Pruebas y evidencias](docs/testing/README.md)

## Seguridad del contenido

El repositorio no debe contener contraseñas maestras reales, claves
criptográficas, tokens, plantillas biométricas de usuarios, copias de bóvedas
con información personal ni configuraciones locales del entorno de desarrollo.
Los datos presentes en las evidencias corresponden a cuentas y credenciales
ficticias utilizadas durante las pruebas.
