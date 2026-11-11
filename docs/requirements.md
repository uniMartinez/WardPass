[No Verificado]

# Requisitos de la variante

## Requisitos funcionales

| ID | Requisito |
|---|---|
| RF-01 | El ESP32-S3-Zero ejecuta la interfaz, bóveda, autenticación, biometría y USB. |
| RF-02 | El sistema admite un propietario y guarda su plantilla en el slot 0 del FPM10A. |
| RF-03 | El alta biométrica captura dos muestras separadas por retirada del dedo. |
| RF-04 | El acceso exige contraseña maestra y dos coincidencias de huella consecutivas. |
| RF-05 | Las dos coincidencias deben ocurrir dentro de diez segundos y con retirada intermedia. |
| RF-06 | Dos 24LC512 contienen réplicas del mismo mapa de 31 cuentas. |
| RF-07 | Una escritura se confirma primero en el índice de respaldo y luego en el principal. |
| RF-08 | El arranque selecciona el índice autenticado más reciente y repara la copia atrasada. |
| RF-09 | Una sola EEPROM permite lectura degradada; una escritura requiere confirmación local. |
| RF-10 | USB HID escribe usuario, Tab y contraseña solo durante una sesión activa y confirmada. |
| RF-11 | El unico respaldo de cuentas del producto es el area RAW de microSD. CDC no crea ni restaura archivos de cuentas. La sincronizacion es explicita y la restauracion RAW se ofrece en primer inicio sin configurar. |
| RF-12 | La recuperación autenticada intenta corregir credenciales biométricas desincronizadas y solo vacía la base después de probar la nueva clave tras un arranque por alimentación. Si el sensor no conserva la clave, permite cancelar sin borrar la huella. |
| RF-13 | El sistema conserva el límite de 31 cuentas aunque cada EEPROM tenga 64 KiB. |
| RF-14 | La entrada local de texto separa caracteres y acciones, admite doble clic, borrado por pulsación larga y cancelación que restaura el valor original. |

## Requisitos de seguridad

| ID | Requisito |
|---|---|
| RS-01 | La bóveda usa PBKDF2-HMAC-SHA256, HKDF-SHA256 y AES-256-GCM. |
| RS-02 | El tiempo de PBKDF2 se calibra en la placa entre 350 y 500 ms. |
| RS-03 | Cinco fallos activan 30 segundos y diez fallos activan 15 minutos. |
| RS-04 | La sesión caduca tras 120 segundos sin actividad o al desconectar USB. |
| RS-05 | El bloqueo borra claves y buffers sensibles de RAM. |
| RS-06 | El firmware cambia la contraseña de comandos de fábrica del FPM10A por un valor aleatorio. |
| RS-07 | La contraseña del sensor se guarda mediante una transición NVS recuperable tras corte. |
| RS-08 | La plantilla biométrica no se copia a EEPROM, USB ni respaldo. |
| RS-09 | El código propio no inicializa Wi-Fi/BLE ni ofrece nube u OTA; el grafo se audita para detectar APIs no autorizadas. |
| RS-10 | Los eFuses de producción se programan mediante un proceso manual separado. |

## Exclusiones

- No hay cámara, ESP-WHO ni firmware para un segundo microcontrolador.
- No hay prueba de vida en v1.
- No hay enlace UART autenticado con HMAC al FPM10A.
- No hay migración automática desde la variante anterior.
- No se amplía la cantidad de cuentas con el espacio adicional de las 24LC512.

## Criterio de aceptación

La relación entre las pruebas incluidas en el documento de grado y la evidencia
conservada en esta copia se registra en `testing/traceability.csv`.
