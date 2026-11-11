[No Verificado]

# ADR 0007 Contrato binario FPT2

Estado: Aceptado

Fecha: 2026-09-05

## Contexto

El plan rector fija la geometria y los campos de FPT2, pero no define todos los
bytes necesarios para que dos codecs independientes produzcan registros
compatibles. Este ADR completa el contrato despues de contrastarlo con el
firmware existente. Su aprobacion habilita la implementacion secuencial del
codec, seguida por su fixture golden y sus pruebas.

## Base verificada en el firmware existente

- Los formatos productivos `GIDX`, `GREC`, `GCBK` y `GCVP` usan magic ASCII de
  cuatro bytes y serializacion explicita little-endian.
- El blob `FPT1` de la aplicacion de banco usa big-endian, pero su README declara
  que no es un formato de producto. Esa convencion no se hereda en FPT2.
- `CryptoService` usa AES-256-GCM con clave de 32 B, nonce de 12 B y tag de 16 B,
  y entrega `ciphertext || tag` en un bloque contiguo.
- El banco FPM10A ya implementa CRC-32 ISO-HDLC con polinomio reflejado
  `0xEDB88320`, valor inicial y XOR final `0xFFFFFFFF`.
- `ReadSysPara` expone los parametros necesarios para construir el perfil del
  sensor y permite longitudes fisicas de paquete de 32, 64, 128 o 256 B.

Esta decision mantiene esas convenciones y no modifica el flujo principal de
autenticacion, la particion, NVS ni el protocolo UART existente.

## Perfil aprobado

### Codificacion general

- `magic`: bytes ASCII `46 50 54 32`, texto `FPT2`.
- Enteros multibyte: unsigned y little-endian.
- `version`: `0x0002`.
- `algorithm`: `0x01` para AES-256-GCM con tag de 16 B.
- Valores de version o algoritmo desconocidos: rechazo estricto.
- Todos los campos se serializan por offset. No se persisten estructuras C++
  mediante `memcpy`.

### Plantilla y bloque AEAD

- Plaintext: flujo exacto de 1536 B producido por `UpChar`, concatenado en orden
  de recepcion y sin cabeceras ni checksums UART. Los doce campos logicos de
  128 B son la geometria de FPT2 v2; no obligan al sensor a transmitir doce
  paquetes UART fisicos. La longitud fisica se obtiene de `ReadSysPara`.
- Bloque de 1552 B: `ciphertext[1536] || tag[16]`.
- AAD: copia exacta de los 56 bytes `0x000-0x037`.
- `template_id`: 16 B aleatorios, estable mientras se actualiza el mismo dedo y
  nuevo al sustituirlo; el valor completamente cero se rechaza.
- Nonce: 12 B nuevo para cada cifrado; el valor completamente cero se rechaza
  como proteccion contra buffers no inicializados. El codec lo recibe y valida.
  La capa de persistencia de la Fase 4 lo genera mediante `CryptoService::random`
  y reintenta si es cero o coincide con un nonce vigente bajo `K_bio`.
- `sensor_profile`: 8 B autenticados, construidos desde la respuesta big-endian
  de `ReadSysPara` y serializados en FPT2 de este modo:

| Offset | Tamano | Campo | Codificacion y rango |
|---:|---:|---|---|
| `0x00` | 2 B | `system_id` | `uint16` little-endian |
| `0x02` | 2 B | `capacity` | `uint16` little-endian |
| `0x04` | 2 B | `security_level` | `uint16` little-endian |
| `0x06` | 1 B | `packet_length_code` | `uint8`, de 0 a 3 |
| `0x07` | 1 B | `baud_factor` | `uint8`, de 1 a 12 |

  Se excluyen `status_register`, porque es dinamico, y `device_address`, porque
  el protocolo actual fija y valida `0xFFFFFFFF`. El perfil es metadato
  autenticado para compatibilidad y diagnostico; no constituye una identidad
  criptografica del sensor ni provoca por si solo el rechazo de una plantilla.

### CRC de cabecera

- Variante: CRC-32 ISO-HDLC reflejada.
- Polinomio reflejado: `0xEDB88320`.
- Valor inicial: `0xFFFFFFFF`.
- Reflexion de entrada y salida: activada.
- XOR final: `0xFFFFFFFF`.
- Cobertura: bytes `0x000-0x037`, los mismos 56 B usados como AAD.
- Representacion almacenada: `uint32` little-endian en `0x038-0x03B`.
- `reserved` en `0x03C-0x03F`: cuatro bytes cero y rechazo si alguno no es cero.
- Vector normativo: `CRC32("123456789") = 0xCBF43926`.

### Reserva del sector

- Los bytes `0x650-0xFEF` quedan borrados en `0xFF` durante FPT2 version 2.
- El codec no recibe ni valida esa region porque opera sobre el registro de 1616
  B y el commit separado.
- La capa de persistencia no escribe esa reserva y puede comprobar `0xFF` en las
  pruebas de Fase 4 para detectar escrituras fuera de limites.

### Commit de 16 B

| Offset dentro del commit | Tamano | Campo | Codificacion propuesta |
|---:|---:|---|---|
| `0x00` | 4 B | `magic` | ASCII `CMT2` |
| `0x04` | 4 B | `generation` | `uint32` little-endian |
| `0x08` | 4 B | `generation_complement` | `generation XOR 0xFFFFFFFF` como `uint32` |
| `0x0C` | 4 B | `commit_crc32` | CRC-32 ISO-HDLC de los primeros 12 B, little-endian |

Un commit completamente borrado en `0xFF` es invalido. La generacion del commit
debe coincidir con la cabecera autenticada.

### Generaciones y conflictos

- Generacion cero: invalida.
- Primera generacion: uno.
- Actualizacion: suma uno sin wrap.
- `UINT32_MAX`: la actualizacion falla y exige una migracion o reinicializacion
  controlada antes de crear otra generacion.
- Dos slots validos con generaciones diferentes: gana la mayor.
- Dos slots autenticados con igual generacion solo tienen igual contenido si los
  1616 B `0x000-0x64F` son identicos byte a byte. En ese caso se acepta A de
  forma determinista.
- Dos slots autenticados con igual generacion y contenido diferente: conflicto;
  no se selecciona ninguno automaticamente.
- Un cambio de `template_id` representa sustitucion de dedo. La generacion nueva
  puede dominar una generacion anterior con otro identificador dentro del mismo
  rol, pero el commit y la cabecera de cada slot deben ser internamente
  coherentes.

### Errores y orden de validacion

- En `seal`, argumento nulo, generacion cero, rol fuera de rango, `template_id`
  cero o nonce cero aportados por el llamador: `ESP_ERR_INVALID_ARG`.
- En `seal`, capacidad o longitud incorrecta: `ESP_ERR_INVALID_SIZE`.
- En `open` o parseo, magic, campo fijo, rol, generacion, `template_id`, nonce,
  CRC, reservado o commit invalido en los bytes persistidos:
  `ESP_ERR_INVALID_CRC`.
- Version desconocida: `ESP_ERR_INVALID_VERSION`.
- Algoritmo desconocido: `ESP_ERR_NOT_SUPPORTED`.
- Fallo de autenticacion GCM: `ESP_ERR_INVALID_STATE`, respetando el mapeo actual
  de `CryptoService`.
- Conflicto de igual generacion: `ESP_ERR_INVALID_STATE`.
- Desbordamiento de generacion: `ESP_ERR_INVALID_STATE`.

`open` valida en este orden observable: argumentos, tamanos exactos, magic,
version, CRC de cabecera, campos fijos, rol, identificador, nonce y reservado,
algoritmo, commit y coincidencia de generacion, GCM y longitud final del
plaintext. Inicializa `plaintext_size` en cero y borra las 1536 B completas con
`CryptoService::secure_zero` ante cualquier fallo despues de tocar la salida.

## Arquitectura resultante

El codec se implementara como un componente `biometric` independiente y
dependiente solo de `crypto`. Recibiria clave, nonce y metadatos ya construidos;
no derivaria claves, generaria nonces, leeria Flash ni llamaria al FPM10A.

## Consecuencias

La aprobacion de este ADR permite implementar el codec. La fixture golden y las
pruebas se crean solo despues de que la implementacion use este contrato cerrado.
Las pruebas de Flash, cortes, seleccion A/B y FPM10A siguen fuera de la Fase 2 y
no deben iniciarse antes de que existan sus dependencias.

Cambiar cualquiera de estos valores despues de persistir registros requiere una
politica de versionado o migracion.
