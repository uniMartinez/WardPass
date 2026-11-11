# Mapa de memoria

Alcance de verificación: mapa contrastado con `partitions.csv`, las constantes
de los componentes y los ADR conservados. No implica ejecución en hardware.

## EEPROM replicada

Cada 24LC512 contiene una copia completa. Las capacidades no se concatenan.

| Intervalo | Tamaño | Contenido |
|---|---:|---|
| `0x0000` a `0x01FF` | 512 B | Índice A autenticado |
| `0x0200` a `0x03FF` | 512 B | Índice B autenticado |
| `0x0400` a `0x07FF` | 1024 B | Cuenta 0, slots A/B |
| `...` | ... | Cuentas 1 a 29, slots A/B |
| `0x7C00` a `0x7FFF` | 1024 B | Cuenta 30, slots A/B |
| `0x8000` a `0xFFFF` | 32.768 B | Reservado para una versión futura |

El formato ocupa 32.768 bytes y conserva 31 cuentas. Cada cuenta tiene dos
slots de 512 bytes. El espacio superior no se usa para evitar introducir un
cambio de capacidad y formato que el usuario no solicitó.

## Escritura de una cuenta

1. Selecciona el índice A/B autenticado con mayor generación.
2. Escribe el registro cifrado en el slot inactivo de la EEPROM principal.
3. Relee y verifica el registro con AES-GCM.
4. Escribe y verifica el mismo registro en la EEPROM de respaldo.
5. Confirma el índice nuevo en la memoria de respaldo.
6. Confirma el índice nuevo en la memoria principal.
7. Devuelve ambos WP a alta impedancia.

El controlador 24LC512 corta cada transmisión al límite de página de 128 bytes.
El direccionamiento interno usa 16 bits en orden alto-bajo. Después de cada
página ejecuta sondeo de ACK con límite temporal.

## Arranque y reparación

Se leen los índices A/B de ambas EEPROM. Se descartan índices cuya autenticación
falle. La generación válida más reciente es la fuente. La otra memoria se
reconstruye si está atrasada. Si una EEPROM no responde, se informa estado
degradado. Las nuevas escrituras requieren confirmación local en ese estado.

## Partición biométrica interna `bio_tpl`

`partitions.csv` reserva 16 KiB con tipo `data`, subtipo `0x40` y etiqueta
`bio_tpl`. La división lógica es:

| Desplazamiento relativo | Tamaño | Contenido |
|---:|---:|---|
| `0x0000` | 4096 B | Principal A |
| `0x1000` | 4096 B | Principal B |
| `0x2000` | 4096 B | Respaldo A |
| `0x3000` | 4096 B | Respaldo B |

Cada sector contiene un registro FPT2 preparado de 1616 B desde `0x000` hasta
`0x64F`, reserva borrada hasta `0xFEF` y commit de 16 B en `0xFF0`. El detalle
binario y las reglas de conflicto están en
`decisions/ADR-0007-contrato-binario-fpt2.md`.

Una escritura borra el slot inactivo, escribe y autentica el registro preparado
y publica el commit al final. La lectura selecciona la mayor generación válida;
dos slots autenticados con igual generación y contenido diferente se rechazan.

## NVS interna

NVS guarda metadatos y no sustituye las EEPROM:

- etapa de configuración;
- parámetros de contraseña maestra y bloqueo;
- mapa de teclado;
- marcador de recuperación;
- credencial de comandos activa y pendiente del FPM10A;
- marca `pending_ok` de verificación inmediata de la contraseña pendiente;
- velocidad UART detectada;
- secreto de desarrollo, cuando esa configuración está seleccionada;
- versión del perfil biométrico externo;
- configuración autenticada de recuperación descrita en ADR 0009.

Las plantillas de los roles principal y respaldo se conservan cifradas y
autenticadas en `bio_tpl`. El FPM10A recibe temporalmente la referencia con
`DownChar` para ejecutar `Match`; su biblioteca interna se borra durante el alta
o la migración externa.

Las versiones que ensayaron `pwr_guard` y dos palabras en `RTC_NOINIT` fueron
retiradas después de que RESET perdiera el testigo en la placa. La clave NVS
heredada `pwr_guard` se elimina al crear o limpiar una transición, pero ya no
participa en decisiones.

## Respaldo RAW en microSD

La microSD no usa un sistema de archivos para el respaldo del producto. ADR
0008 define un superblock de 4096 B y dos slots A/B de 131072 B, con imagen
EEPROM de 65536 B, envoltura de 48 B, reserva de 64464 B y commit final de
512 B. La geometría ocupada es de 520 bloques de 512 B.

Las plantillas de `bio_tpl` no forman parte de ese respaldo. Una restauración
recupera las cuentas y exige enrolar biometría nueva.
