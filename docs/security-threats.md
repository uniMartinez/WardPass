# Seguridad y modelo de amenazas

Alcance de verificación: controles contrastados con el código fuente y la
configuración conservados. Los riesgos de resistencia física no se verificaron.

## Activos

- contraseña maestra y claves derivadas;
- nombres, usuarios, contraseñas y metadatos de cuentas;
- código y clave temporal de respaldo;
- plantillas biométricas externas cifradas en `bio_tpl`;
- contraseña de comandos del FPM10A;
- secreto del dispositivo.

## Controles implementados

- PBKDF2-HMAC-SHA256 calibrado, HKDF-SHA256 y AES-256-GCM;
- dos copias de EEPROM con registros e índices autenticados;
- WP por drenaje abierto y verificación después de escribir;
- contraseña maestra seguida de dos coincidencias contra una referencia FPT2
  autenticada, con fallback del rol principal al de respaldo;
- retirada del dedo entre coincidencias;
- bloqueos temporales y expiración de sesión;
- confirmación local antes de escritura HID, revelado, respaldo o recuperación;
- borrado explícito de buffers sensibles al bloquear;
- respaldo de cuentas exclusivo en microSD RAW; CDC generico sin comandos
  de respaldo o restauracion de cuentas (FW-2026-10-26-01);
- credencial de comandos del sensor con diario NVS y permiso volátil por sesión;
- derivación separada de `K_bio` mediante HKDF-SHA256 y cifrado AES-256-GCM de
  cada registro FPT2;
- ausencia de inicialización o APIs de producto para Wi-Fi, BLE, nube y OTA.

## Riesgos residuales

### Suplantación de huella

No hay prueba de vida. Una reproducción física de una huella puede ser aceptada
por el sensor. La calidad y resistencia del algoritmo interno del FPM10A no están
verificadas por este proyecto.

### UART del sensor

La contraseña del FPM10A controla comandos, pero no cifra el enlace. Tampoco
aporta nonces, secuencias ni HMAC por trama. Acceso físico a GPIO43, GPIO44 y GND
permite observar tráfico y puede permitir reproducirlo o inyectarlo. Encapsular
el cableado, detectar apertura y usar un sensor con protocolo criptográfico son
mitigaciones de otra versión, no funciones implementadas aquí.

### Protección de plantillas

Las referencias persistentes del producto se almacenan en `bio_tpl`, no en la
biblioteca interna del sensor. Cada rol usa dos slots A/B con AES-256-GCM,
metadatos autenticados y commit separado. La referencia se descifra en RAM y se
carga temporalmente con `DownChar` para la comparación.

No se verificó el borrado forense de la Flash, la RAM ni la memoria interna del
FPM10A. El flag `encrypted` de `partitions.csv` depende de Flash Encryption; el
perfil conservado no programa eFuses automáticamente.

### Contraseña maestra comprometida

El segundo factor reduce el acceso casual, pero un atacante con la contraseña y
capacidad para manipular el UART del sensor puede intentar eludir la biometría.

### Acceso físico al ESP32-S3

El perfil de desarrollo conserva JTAG, descarga ROM y eFuses reversibles. No es
un perfil de producción. Secure Boot v2, Flash Encryption, HMAC eFuse, bloqueo de
JTAG y restricción de descarga requieren un procedimiento separado y validado
en placas de prueba.

### Bus I2C bloqueado

Dos EEPROM toleran corrupción o fallo interno independiente, pero no una avería
que mantenga SDA o SCL permanentemente en nivel bajo.

### Disponibilidad

Un sensor ausente, un UART interferido, ambas EEPROM ausentes o un bus I2C
bloqueado impiden el funcionamiento normal. La réplica prioriza integridad y no
resuelve todos los fallos comunes.

## Recuperación biométrica

La recuperación biométrica destructiva exige contraseña maestra y dos
confirmaciones. Vacía la biblioteca interna del sensor y `bio_tpl`; no recupera
una identidad biométrica perdida. El propietario debe enrolar de nuevo los
roles principal y respaldo.

## Producción

Antes de programar eFuses:

1. Congele la versión y conserve binarios reproducibles.
2. Pruebe Secure Boot y Flash Encryption en placas distintas.
3. Defina custodia de claves y procedimiento de recuperación.
4. Verifique que USB, respaldo, NVS y actualizaciones de fábrica siguen operando.
5. Programe eFuses manualmente con revisión de dos personas.

El firmware no programa eFuses automáticamente.
