[No Verificado]

# ADR 0008 Formato binario de respaldo y recuperacion

Fecha: 2026-09-06

Estado: aceptado.

## Contexto

El plan fija SDSPI raw, bloques de 512 B, un superblock de 4096 B, dos slots de
131072 B, imagen EEPROM de 65536 B, envoltura estable de 48 B, reserva de
64464 B y commit de 512 B. No fija todos los offsets internos de cabecera,
magic, endianess, CRC ni la referencia exacta a la envoltura dentro del
manifiesto.

El perfil binario se contrasta con el firmware existente.
`AccountRepository`, `BiometricRecordCodec` y
`BackupService` serializan enteros en little-endian, usan versiones explicitas,
rechazan reservas no nulas y separan validacion estructural de autenticacion.
El contrato de esta ADR conserva esas convenciones.

## Decision

- Todos los enteros multibyte se serializan en little-endian.
- El superblock usa magic `GVBKSB1\0`, version 1, cabecera efectiva de 64 B,
  CRC32 ISO-HDLC en 0x3C y ceros hasta completar 4096 B.
- La cabecera PREPARED usa magic `GVB1`, version 1 y exactamente 512 B.
- El commit usa magic `GVC1`, version 1 y exactamente 512 B.
- El manifiesto canonico usa magic `GVM1` y exactamente 124 B.
- El AAD de la envoltura usa magic `GVW1` y exactamente 94 B.
- La referencia inmutable a la envoltura es SHA-256 de sus 48 B.
- Las reservas de la version 1 deben contener cero.
- El lector limita PBKDF2 a 10000..2000000 iteraciones, los mismos limites ya
  presentes en `AuthenticationService`. La calibracion definitiva permanece
  pendiente de medicion en ESP32-S3.
- La generacion del slot externo es la generacion autenticada del repositorio
  interno. Repetir la misma generacion y el mismo hash no reescribe el medio;
  una misma generacion con imagen distinta se rechaza.
- La comparacion de divergencia cubre los 65536 B de la imagen EEPROM,
  incluida la mitad actualmente reservada.

## Cabecera PREPARED de 512 B

| Offset | Bytes | Campo |
|---:|---:|---|
| 0x000 | 4 | magic `GVB1` |
| 0x004 | 2 | format_version |
| 0x006 | 2 | header_size |
| 0x008 | 8 | authenticated_repository_generation |
| 0x010 | 1 | slot_id, 0 A o 1 B |
| 0x011 | 1 | state, 1 PREPARED |
| 0x012 | 2 | kdf_identifier |
| 0x014 | 2 | kdf_version |
| 0x016 | 2 | manifest_version |
| 0x018 | 4 | image_length |
| 0x01C | 2 | wrapper_length |
| 0x01E | 2 | reservado cero |
| 0x020 | 4 | logical_block_size |
| 0x024 | 4 | slot_size |
| 0x028 | 4 | image_offset |
| 0x02C | 4 | wrapper_offset |
| 0x030 | 4 | reserved_length |
| 0x034 | 4 | commit_offset |
| 0x038 | 16 | vault_id |
| 0x048 | 16 | password_salt |
| 0x058 | 4 | pbkdf2_iterations |
| 0x05C | 16 | recovery_mix_salt |
| 0x06C | 12 | recovery_nonce |
| 0x078 | 32 | image_sha256 |
| 0x098 | 32 | wrapper_sha256 |
| 0x0B8 | 32 | manifest_hmac_sha256 |
| 0x0D8 | 4 | header_crc32 |
| 0x0DC | 292 | reservado cero |

## Commit de 512 B

| Offset | Bytes | Campo |
|---:|---:|---|
| 0x000 | 4 | magic `GVC1` |
| 0x004 | 2 | format_version |
| 0x006 | 2 | commit_size |
| 0x008 | 8 | generation |
| 0x010 | 8 | complemento de generation |
| 0x018 | 1 | slot_id |
| 0x019 | 7 | reservado cero |
| 0x020 | 32 | SHA-256 de la cabecera PREPARED completa |
| 0x040 | 32 | image_sha256 |
| 0x060 | 4 | commit_crc32 |
| 0x064 | 412 | reservado cero |

## Manifiesto autenticado

El HMAC-SHA256 se calcula con `K_backup_auth` sobre, en orden: magic y
versiones, `vault_id`, generacion, tamaño de bloque, tamaño de slot, tamaño de
imagen, `slot_id`, tres ceros, hash de imagen, hash de envoltura, offset y
tamaño de envoltura y offset de commit. La codificacion tiene 124 B y no usa
padding de estructuras C++.

`K_backup_auth` se deriva por HKDF-SHA256 desde la Vault key, sin salt y con la
etiqueta exacta `vault/recovery/manifest/v1`.

## AAD estable de la envoltura

El AAD concatena magic, `vault_id`, identificador y version KDF,
`password_salt`, contador PBKDF2, `recovery_mix_salt`, `recovery_nonce` y la
etiqueta exacta `vault/recovery/wrap/v1`. No contiene generacion, slot ni hash
de imagen.

## Consecuencias

La cabecera puede descartarse por CRC antes del HMAC. El CRC y el commit son
transaccionales y no sustituyen HMAC o AES-GCM. El lector exige el tamaño total
y las reservas nulas antes de interpretar datos. El formato no depende de
estructuras empaquetadas ni de la endianess nativa del compilador.

No se ha ejecutado este contrato en el ESP32-S3 ni sobre una microSD. No se ha
medido PBKDF2 y no se ha validado atomicidad fisica de sectores.
