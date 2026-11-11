# ADR 0010 Pinout compartido de OLED RTC y microSD

Fecha: 2026-10-15. Estado: aceptado.
Identificador: HW-2026-10-15-01.

## Contexto

Se definio un nuevo mapa completo de conexiones para ESP32-S3-Zero. Las
pruebas individuales anteriores de RTC y microSD usaban GPIO del encoder
y del LED. OLED y RTC deben compartir SDA5/SCL6, mientras las dos EEPROM
conservan su propio bus SDA10/SCL11.

## Decision

`components/board/include/vault/board/pins.hpp` es la fuente central del mapa.
Se conservan CLK1/DT2/SW4 para el encoder y UART1 sobre TX43/RX44 para FPM10A.
Se asignan microSD MISO42/MOSI41/SCLK40/CS39, RTC COT18/INT17, OLED y RTC
SDA5/SCL6, LED rojo8/verde7/azul13, WP principal12 y WP secundaria9.

Las aliases `kRtcSda`, `kRtcScl` y `kRtcBusPort` comparten los valores de OLED.
La comprobacion constexpr incluye cada linea compartida una sola vez y
rechaza repeticiones en las otras 23 lineas del mapa. No se agrega un segundo
controlador I2C sobre SDA5/SCL6.

El perfil SDSPI del producto se denomina
`CONFIG_VAULT_RECOVERY_SDSPI_PRODUCT`. El nombre anterior terminado en
`_38_41` se migra mediante `sdkconfig.rename`. La configuracion predeterminada
quedo deshabilitada al aplicar HW-2026-10-15-01. Posteriormente,
FW-2026-10-15-02 habilita este perfil de forma
predeterminada en Kconfig, sdkconfig.defaults y sdkconfig. El overlay se
conserva por compatibilidad, pero ya no es necesario para habilitar microSD.

Los diagnosticos de RTC y microSD consumen el componente board. El capturador
microSD valida el banner del pinout antes de enviar pruebas de lectura o
escritura, para detectar una aplicacion antigua aun instalada.

## Consecuencias y limites

- El hardware debe recablearse antes de cargar una aplicacion compilada con
  este mapa. Este cambio no flashea la placa.
- El RTC dispone de pines centrales y diagnostico actualizado. No se agrega
  lectura del calendario al flujo del producto; una integracion posterior
  debe reutilizar el bus que actualmente crea `Ssd1306Display`.
- OLED y RTC comparten I2C0. RTC 0x51 y EEPROM secundaria 0x51 pertenecen a
  buses distintos y no se trasladan las EEPROM a I2C0.
- Los resultados previos de hardware conservan su pinout y binario historicos.
- El mapa de desarrollo SDSPI GPIO5/7/9/3 sigue siendo historico de banco y
  colisiona con SDA compartida, LED verde y WP secundaria del nuevo producto.
- La compilacion no valida el cableado fisico nuevo.
