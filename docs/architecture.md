# Arquitectura

Alcance de verificación: descripción contrastada con el código fuente y la
configuración conservados. No implica ejecución en hardware.

## Vista general

La variante usa un solo ESP32-S3-Zero. El `ProductController` coordina la
interfaz local, el segundo factor FPM10A, el repositorio cifrado y USB. Ya no
existe un protocolo entre dos placas.

```mermaid
flowchart LR
    U["Usuario"] --> E["Encoder y OLED"]
    E --> P["ProductController"]
    P --> A["Autenticación"]
    A --> C["Criptografía y NVS"]
    A --> F["FPM10A por UART1"]
    P --> R["Repositorio de cuentas"]
    R --> S["Réplica 24LC512 principal y respaldo"]
    P --> X["USB compuesto HID y CDC"]
```

## Capas

| Componente | Responsabilidad |
|---|---|
| `board` | Mapa fijo de GPIO para SKU 25081. |
| `ui`, `encoder`, `editor`, `led` | Presentación, gestos, estado del editor y señales locales. |
| `fingerprint` | Protocolo binario FPM10A, credencial UART por sesión y transferencia de plantillas. |
| `biometric` | Formato autenticado FPT2 para plantillas externas. |
| `biometric_store` | Persistencia A/B de los roles principal y respaldo en `bio_tpl`. |
| `biometric_enrollment` | Alta, controles positivo y negativo y commit de cada rol. |
| `biometric_authentication` | Carga de referencia, doble `Match` y fallback al rol de respaldo. |
| `storage` | I2C, WP, páginas de 128 bytes, ACK polling y presencia de las dos EEPROM. |
| `crypto` | Derivación, cifrado autenticado, aleatoriedad y borrado seguro. |
| `auth` | Contraseña maestra, dos coincidencias, sesión y bloqueos temporales. |
| `vault` | Registros, índices A/B, réplica y reparación. |
| `recovery_backup` | Respaldo RAW A/B de microSD y restauracion autenticada. Unico mecanismo de respaldo del producto. |
| `vault_usb` | HID para escritura y CDC como transporte generico sin comandos de respaldo de cuentas. |
| `audit` | Eventos filtrados sin secretos. |
| `product` | Flujo de configuración, menús, autenticación y recuperación. |

## Interfaz dinámica

`ProductController` y los demás consumidores crean un `UiFrame` efímero con el
texto, la selección, el icono, el pie, el progreso y la fase requeridos. El
componente `ui` lo compone en un framebuffer único de 512 bytes y
`Ssd1306Display` lo envía al panel.

La retícula se implementa como componentes compartidos: cabecera de 8 píxeles,
dos filas de 7 píxeles, pie de 7 píxeles y tres separadores de un píxel. Fuente,
iconos y primitivas viven dentro de `ui`; la máquina de estados no conoce
coordenadas ni bytes del SSD1306.

La interfaz se genera en tiempo de ejecución y no depende de bitmaps completos.
Consulte `decisions/ADR-0001-renderer-ui-dinamico.md` y
`ui/renderer-dinamico.md`.

La entrada de texto usa `ButtonGesture` para clasificar 1X, 2X y HOLD, y
`TextEditorState` para separar selección de caracteres y acciones. El estado del
editor no conoce el framebuffer. `ProductController` conserva el valor original,
aplica la transacción y entrega cadenas efímeras a `UiFrame`. Consulte
`decisions/ADR-0002-editor-texto-carrusel.md` y `ui/editor-carrusel.md`.

## Configuración inicial

1. Inicializa NVS, pantalla, entrada, LED, EEPROM, FPM10A y USB.
2. Crea y confirma la contraseña maestra.
3. Genera sales, claves y secreto de desarrollo o usa el mecanismo de producción.
4. Formatea y replica el mapa de bóveda.
5. Prepara la credencial UART del FPM10A para la sesión autenticada.
6. Borra la biblioteca interna del sensor y los cuatro slots externos cuando
   corresponde a un alta o migración inicial.
7. Enrola un dedo principal y otro de respaldo, exporta cada plantilla y la
   confirma en `bio_tpl` después de los controles funcionales.
8. Selecciona el mapa de teclado US o español latinoamericano.
9. Entra en estado bloqueado.

Cada etapa se guarda en NVS. El perfil conservado habilita la compatibilidad de
credencial FPM10A por sesión descrita en ADR 0011. Después de aceptar la
contraseña maestra, el controlador prueba las credenciales conocidas y, si el
sensor solo responde a la clave de fábrica, reaplica una credencial conocida
con `SetPwd` y `VerifyPwd`. Si todavía no existe, guarda primero un valor
pendiente en NVS y después lo configura en el sensor.

La marca `pending_ok` registra la verificación inmediata, no demuestra que la
credencial sobreviva a un corte. El permiso de sesión es volátil y se revoca al
bloquear. Perder la credencial UART no borra `bio_tpl` ni autoriza una
recuperación destructiva.

El enrolamiento muestra por separado la primera captura, retirada, segunda
captura, creación y exportación del modelo, comprobación del otro rol,
persistencia preparada y controles positivo y negativo. El commit se escribe
solo después de superar esos controles. Durante las fases de espera, 2X cancela
la operación sin avanzar la etapa persistida.

## Autenticación

1. El usuario introduce la contraseña maestra.
2. El controlador prepara la credencial UART de la sesión.
3. `AuthenticationService` deriva `K_bio` con HKDF-SHA256 desde la Vault key,
   el secreto del dispositivo y la etiqueta
   `vault/fpm10a/template/v1`.
4. El servicio abre y autentica la plantilla principal desde `bio_tpl`, la
   carga en `CharBuffer2` mediante `DownChar` y espera una muestra en
   `CharBuffer1`.
5. El usuario retira el dedo y realiza una segunda captura.
6. Los dos `Match` deben corresponder al mismo `template_id` FPT2.
7. Si el rol principal no coincide, se intenta el rol de respaldo con la misma
   regla. Una coincidencia abre una sesión de 120 segundos.

La puntuación del sensor se conserva como dato de la operación, pero no
sustituye la validación del rol y del `template_id` autenticados.

## Recuperación

La recuperación biométrica destructiva exige contraseña maestra y dos
confirmaciones locales. El firmware guarda un marcador y reinicia. En el
siguiente arranque vuelve a exigir la contraseña maestra, prepara la sesión
UART, vacía la biblioteca interna del FPM10A y borra `bio_tpl`. Después exige
enrolar de nuevo los roles principal y respaldo.

La restauración desde microSD es un flujo distinto. Valida el respaldo RAW,
restaura las EEPROM y la credencial maestra local, pero no importa plantillas
del equipo anterior. El dispositivo restaurado también exige biometría nueva.

## Cambio de frontera de confianza

El diseño anterior podía autenticar mensajes entre dos ESP32. El FPM10A usa un
UART local y su contraseña de comandos, pero esa contraseña no cifra ni autentica
cada trama con un código criptográfico moderno. Un atacante con acceso físico a
los cables puede observar o reproducir tráfico. Consulte `security-threats.md`.
