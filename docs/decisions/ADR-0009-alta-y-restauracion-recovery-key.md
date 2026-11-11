[No Verificado]

# ADR 0009 Alta y restauracion de recovery key

Fecha: 2026-09-06

Estado: aceptado.

## Contexto

El plan exige una recovery key aleatoria de 32 B, presentacion legible en varias
pantallas, confirmacion de grupos elegidos al azar, creacion unica de la
envoltura estable y borrado del material temporal. No define el alfabeto, el
numero de grupos, el formato del registro local ni el orden recuperable de una
restauracion sobre un dispositivo nuevo.

El firmware existente limita las contrasenas a 128 B, conserva las credenciales
locales en NVS y confirma la EEPROM de respaldo antes que la principal. Esta
decision mantiene esos limites y convenciones.

## Representacion de la recovery key

- Se codifican los 256 bits con el alfabeto Crockford Base32 canonico
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
- No se aceptan minusculas ni equivalencias ambiguas durante la decodificacion.
- El resultado tiene 52 caracteres, distribuidos en 13 grupos de 4.
- Los cuatro bits de relleno del ultimo simbolo deben ser cero. Un valor no
  canonico se rechaza.
- El reto contiene tres numeros de grupo distintos entre 1 y 13. La seleccion
  usa rechazo de valores 247..255 antes del modulo 13 para evitar sesgo.
- Una respuesta incorrecta, repetida o ajena al reto cancela el alta completa.

## Registro local

El namespace NVS es `vault_recovery` y la clave es `config_v1`. La presencia de
un registro autenticado significa que el usuario ya supero la confirmacion de
custodia o que una restauracion autenticada quedo en curso.

El registro tiene exactamente 160 B:

| Offset | Tamano | Campo |
|---:|---:|---|
| 0 | 4 | magic `GVRC` |
| 4 | 2 | version 1 little-endian |
| 6 | 2 | tamano 160 little-endian |
| 8 | 4 | reserva nula |
| 12 | 16 | `vault_id` |
| 28 | 2 | `kdf_identifier` |
| 30 | 2 | `kdf_version` |
| 32 | 16 | `password_salt` |
| 48 | 4 | `pbkdf2_iterations` |
| 52 | 16 | `recovery_mix_salt` |
| 68 | 12 | `recovery_nonce` |
| 80 | 48 | `wrapped_vault_key_for_recovery` estable |
| 128 | 32 | HMAC-SHA256 de los bytes 0..127 |

El HMAC usa `K_backup_auth`, derivada desde la Vault key conforme a ADR 0008.
El registro no contiene recovery key, contrasena, K_password, K_recovery,
device secret ni Vault key en claro.

## Orden del alta

1. Rechazar el alta si ya existe un registro local.
2. Recibir temporalmente la contrasena maestra y la Vault key desde un estado
   autenticado del producto.
3. Generar `vault_id`, salts, nonce y recovery key con el generador del ESP32-S3.
4. Mostrar los 13 grupos y despues los tres grupos del reto.
5. Crear la envoltura solo si las tres respuestas son exactas.
6. Guardar y releer el registro autenticado.
7. Borrar contrasena, recovery key, Vault key, representacion y claves
   temporales de los buffers del servicio.

## Orden de restauracion

1. Exigir un dispositivo sin credencial maestra configurada y sin repositorio
   montado.
2. Validar superblock, estructura, CRC, reservas y commit antes de ejecutar el
   KDF. Esos datos todavia se consideran no autenticados.
3. Desenvolver la Vault key por separado para cada candidato A/B.
4. Derivar `K_backup_auth` y verificar HMAC, hashes y commit. Solo entonces el
   candidato se considera autenticado.
5. Rechazar dos candidatos autenticados con identidades estables distintas o
   una misma generacion divergente.
6. Persistir o validar el registro local. Esto permite reanudar despues de un
   corte sin sustituir silenciosamente la identidad del respaldo.
7. Escribir primero la EEPROM de respaldo y despues la principal. En cada una
   se escriben datos y reservas, luego el indice inactivo y al final el indice
   activo. Cada copia se protege y relee completa.
8. Crear la credencial local envolviendo la Vault key recuperada con un nuevo
   secreto de dispositivo local.
9. Mantener el estado en segundo factor pendiente y exigir enrolamiento de
   huellas nuevas. Las plantillas del dispositivo anterior no se importan.

## Limites

- El contador PBKDF2 del respaldo solo se acepta entre 10000 y 2000000. La
  calibracion fisica definitiva sigue pendiente.
- La compilacion no verifica que NVS resista cortes en cada punto ni que una
  EEPROM real complete la relectura integral.
- La integracion OLED y la seleccion definitiva de GPIO no forman parte de
  este ADR.
