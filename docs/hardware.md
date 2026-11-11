[No Verificado]

# Hardware y asignación GPIO

## Placa seleccionada

El perfil corresponde a la Waveshare ESP32-S3-Zero base, SKU 25081. La página
oficial identifica esta variante con ESP32-S3FH4R2, 4 MB de Flash y 2 MB de
PSRAM. La variante N8R8 es otro SKU y no usa este perfil.

Waveshare indica que GPIO33 a GPIO37 se destinan a la PSRAM y no están expuestos.
El LED WS2812 integrado usa GPIO21. GPIO43 y GPIO44 son los pads de UART0 por
defecto, pero el firmware asigna a ellos el periférico UART1 y reserva USB para
HID/CDC. Fuentes: [documentación](https://docs.waveshare.com/ESP32-S3-Zero) y
[esquemático](https://files.waveshare.com/wiki/ESP32-S3-Zero/ESP32-S3-Zero-Sch.pdf).

## Mapa de pines

Mapa vigente en esta copia. Los numeros corresponden a GPIO del ESP32, no a
posiciones del conector.

| GPIO | Función |
|---:|---|
| 1 | Encoder CLK, canal A, con pull-up |
| 2 | Encoder DT, canal B, con pull-up |
| 4 | Encoder SW, pulsador, con pull-up |
| 5 | SDA compartida por OLED y RTC PCF8563 |
| 6 | SCL compartida por OLED y RTC PCF8563 |
| 10 | EEPROM SDA |
| 11 | EEPROM SCL |
| 12 | WP de EEPROM principal |
| 9 | WP de EEPROM secundaria o de respaldo |
| 8 | LED rojo externo |
| 7 | LED verde externo |
| 13 | LED azul externo |
| 18 | COT o CLKOUT del RTC, entrada del ESP32 |
| 17 | INT del RTC, entrada del ESP32 |
| 42 | microSD MISO |
| 41 | microSD MOSI |
| 40 | microSD SCLK |
| 39 | microSD CS |
| 19 | USB nativo D- |
| 20 | USB nativo D+ |
| 21 | WS2812 integrado, reservado y sin uso |
| 43 | UART1 TX del ESP32 hacia RX del FPM10A |
| 44 | UART1 RX del ESP32 desde TX del FPM10A |

Reservas del diseño:

- GPIO0, GPIO3, GPIO45 y GPIO46 no se asignan a periféricos que alteren el arranque.
- GPIO33 a GPIO37 no se usan.
- GPIO14, GPIO15, GPIO16, GPIO38, GPIO47 y GPIO48 no se asignan en este mapa.
- El código comprueba en compilación que las 23 líneas distintas no se repiten.
  SDA/SCL de OLED y RTC se comparten de forma intencional en I2C0.

## LED RGB

El LED externo es de ánodo común. Conecte el ánodo común a 3,3 V y los cátodos
rojo, verde y azul a GPIO8, GPIO7 y GPIO13, respectivamente. Cada cátodo debe
llevar su propia resistencia calculada para el LED. La lógica es activa en nivel
bajo: 0 enciende un canal y 1 lo apaga.

## OLED

- SSD1306 de 128 x 32 píxeles.
- Bus I2C0, SDA GPIO5 y SCL GPIO6, a 400 kHz para la OLED.
- Dirección primaria `0x3C` y alternativa `0x3D`.
- Alimentación desde 3,3 V y GND del ESP32-S3-Zero.
- Pull-ups externas de 4,7 kOhm si el módulo no las incorpora.
- El adaptador SSD1306 invierte ambos ejes (giro de 180 grados) para el montaje
  previsto. La correccion se
  aplica al inicializar el panel, sin cambiar las coordenadas del renderer.

## RTC PCF8563

- SDA GPIO5 y SCL GPIO6, compartidas con OLED en I2C0.
- COT o CLKOUT a GPIO18 e INT a GPIO17, recibidas como entradas.
- El firmware principal todavia no lee el calendario ni procesa COT/INT; el
  mapa reserva los pines para esa integración.
- El RTC usa direccion `0x51` en I2C0. La EEPROM secundaria usa `0x51` en I2C1,
  con SDA10/SCL11; son buses distintos.
- El bus del producto se crea en `Ssd1306Display`. Un consumidor RTC integrado
  debe reutilizar ese bus, no crear otro controlador sobre los mismos GPIO.

## microSD

El mapa de producto usa MISO42, MOSI41, SCLK40 y CS39. El controlador SDSPI
toma estos valores de `pins.hpp`.

Desde el cambio FW-2026-10-15-02, la configuracion predeterminada habilita
`CONFIG_VAULT_RECOVERY_SDSPI_PRODUCT=y` en Kconfig y `sdkconfig.defaults`.
SDSPI puede deshabilitarse de forma explicita en menuconfig. Habilitarlo no
inicializa ni escribe la tarjeta al
arrancar: se mantienen los flujos de solicitud local y confirmacion.
La seleccion anterior
`CONFIG_VAULT_RECOVERY_SDSPI_PRODUCT_38_41` se migra mediante `sdkconfig.rename`
al perfil de producto con el mapa actualizado; su nombre no conserva el
cableado antiguo.

## EEPROM 24LC512

Microchip documenta 512 Kbit, organización 64K x 8, I2C de hasta 400 kHz,
alimentación de 2,5 V a 5,5 V y página de escritura de 128 bytes. Fuente:
[24LC512](https://www.microchip.com/en-us/product/24lc512).

| Señal | Principal | Respaldo |
|---|---|---|
| Dirección | `0x50` | `0x51` |
| A0 | GND | 3,3 V |
| A1 | GND | GND |
| A2 | GND | GND |
| SDA | GPIO10 | GPIO10 |
| SCL | GPIO11 | GPIO11 |
| WP | GPIO12 | GPIO9 |
| VCC | 3,3 V | 3,3 V |
| VSS | GND | GND |

Use una pareja de pull-ups de 4,7 kOhm en SDA/SCL, un pull-up de 10 kOhm por
WP y 100 nF de desacoplo junto a cada memoria. El firmware deja WP en alta
impedancia para proteger y lo lleva a nivel bajo con salida de drenaje abierto
durante una escritura. Las escrituras se dividen en páginas de 128 bytes y se
sondea ACK hasta que el dispositivo vuelve a responder.

## FPM10A

La guía técnica consultada describe alimentación de 3,6 V a 6 V, consumo de
operación de 120 mA y UART TTL con VCC, GND, RXD y TXD. No puedo verificar que
esa guía corresponda al lote físico adquirido.

Conexión prevista:

| FPM10A | ESP32-S3-Zero |
|---|---|
| VCC | 5 V regulados |
| GND | GND común |
| RXD | GPIO43, TX del ESP32 |
| TXD | GPIO44, RX del ESP32, condicionado si supera 3,3 V |

Antes de conectarlo, mida el nivel alto de TXD del sensor. Si supera el máximo
admitido por el ESP32-S3, instale un traductor de nivel o divisor apropiado. No
puedo verificar que el TXD de todos los módulos vendidos como FPM10A sea de 3,3 V.

El controlador prueba 57.600, 9.600 y 115.200 bit/s porque la velocidad de
fábrica del módulo concreto no está verificada. El valor preferido se configura
en Kconfig.

## Alimentación

Use una fuente común regulada de 5 V para la placa y el sensor, GND común y
desacoplo local. No alimente el FPM10A desde el pin de 3,3 V. Dimensione la
fuente después de medir el pico real del conjunto y conserve margen. El
funcionamiento eléctrico debe validarse con instrumental antes de usar la bóveda.
