# Recorrido del código propio

Alcance de verificación: recorrido contrastado con el código fuente conservado.
No implica ejecución en hardware.

Este documento comenta el comportamiento por operaciones y decisiones, no cada
línea sintáctica. Los comentarios del código explican restricciones, motivos y
recuperación cuando la intención no es evidente.

## Arranque

`app_main()` inicializa NVS. Si la inicialización falla, registra el error y
detiene el arranque sin borrar datos. Cuando NVS está disponible, crea
`ProductController` y ejecuta `run()`.

`ProductController::initialize()` inicia servicios en un orden que permite
mostrar errores locales. El producto consulta el marcador de recuperación antes
de entrar en la configuración normal. Si existe, `process_pending_recovery()`
vuelve a exigir la contraseña maestra, prepara la sesión UART y ejecuta el
borrado solicitado de la biblioteca interna y `bio_tpl`. El marcador no
autoriza por sí solo una operación destructiva.

## Interfaz OLED dinámica

Cada vista se describe con `UiFrame`. El modelo contiene punteros temporales a
cabecera, dos líneas y pie, además de selección, alineación, iconos, progreso y
fase. `Display::render_frame()` consume el modelo de forma síncrona.

`Renderer::render()` limpia el framebuffer y dibuja tres separadores. Después
delega cabecera, filas y pie en `ui_components.cpp`. Las filas normales usan
fondo blanco y texto negro; la fila seleccionada invierte ambos y agrega el
indicador `>`.

`ui_font.cpp` obtiene un glifo de 5 píxeles de ancho. Las minúsculas y los
símbolos usan siete filas; mayúsculas y dígitos usan seis. Los signos insertables
y auxiliares se mantienen distintos dentro del catálogo usado por los
carruseles.
`ui_primitives.cpp` empaqueta los píxeles en cuatro páginas de ocho filas del
SSD1306 y recorta cualquier coordenada fuera de 128 x 32.

`Ssd1306Display` conserva un solo framebuffer de 512 bytes. Los métodos
anteriores de pantalla crean internamente un `UiFrame`, de modo que los
consumidores pueden migrarse sin duplicar la lógica de dibujo.

`ProductController` crea cuadros explicitos para huella y operaciones locales. Los cuadros de transferencia de respaldos CDC fueron retirados en FW-2026-10-26-01.
Las fases modifican el icono de huella. Respaldo y restauración actualizan el
pie con bytes transferidos o tiempo restante. No se agregó una espera visual al
renderer.

## Entrada de texto

`EncoderInput` conserva el debounce de 35 ms y HOLD de 700 ms. Después del
primer clic corto inicia un temporizador de 300 ms. Si llega otro clic antes de
vencer publica `DoubleSelect`; de lo contrario publica `Select`. La clase pura
`ButtonGesture` contiene la clasificación y el driver solo conecta GPIO,
temporizador y cola de eventos.

`TextEditorState` mantiene `CharacterSelection` o `ActionMenu`, el modo actual y
los índices circulares. `ProductController::edit_text()` conserva una copia del
valor original, modifica el búfer de trabajo y compone cada cuadro. `FIN` acepta,
`CAN` restaura la copia y 2X dentro de acciones vuelve al editor sin aplicar la
opción señalada. La copia temporal se borra al salir.

## Protocolo FPM10A

`Fpm10a::initialize()` instala UART1 con buffer RX, 8N1 y sin control de flujo,
carga el diario de credenciales y detecta la velocidad. En el perfil de
compatibilidad conservado difiere `VerifyPwd`, la sonda de fábrica y `SetPwd`
hasta que `AuthenticationService` entra en `PasswordAccepted`.

`prepare_external_session()` revoca primero cualquier permiso anterior, vuelve
a cargar el diario y prueba la credencial pendiente, la activa y, por último,
la de fábrica. Si solo responde la de fábrica, reaplica una credencial conocida
con `SetPwd` y `VerifyPwd`. Si no existe una credencial conocida, persiste un
valor pendiente antes de enviarlo al sensor. Un fallo del diario, `SetPwd` o
`VerifyPwd` no habilita la sesión externa.

La marca `pending_ok` indica verificación inmediata, no persistencia después de
un corte. El permiso externo es volátil y se revoca al bloquear. El perfil no
interpreta una pérdida de credencial UART como orden para borrar plantillas.

`command()` construye la cabecera `0xEF01`, dirección `0xFFFFFFFF`, tipo,
longitud, instrucción, parámetros y checksum en orden big-endian. Vacía RX antes
de transmitir, espera que TX termine y lee exactamente la respuesta. Rechaza
cabecera, dirección, tipo, longitud o checksum incorrectos.

`capture_to_buffer()` repite `GetImage` mientras no haya dedo. Cuando recibe una
imagen válida ejecuta `GenChar` en el buffer solicitado. `wait_for_removal()`
repite `GetImage` hasta recibir el código de ausencia.

`BiometricEnrollmentService::enroll()` captura dos muestras, ejecuta
`RegModel`, exporta exactamente 1536 B con `UpChar` y comprueba que el dedo sea
distinto del otro rol. Después escribe un registro FPT2 preparado, lo relee,
realiza controles positivo y negativo con `DownChar` y `Match`, y solo entonces
publica el commit. El controlador ejecuta primero el rol principal y después el
de respaldo.

`BiometricAuthenticationService::authenticate()` abre la referencia principal
desde `bio_tpl`, la carga en `CharBuffer2` y compara dos capturas consecutivas
de `CharBuffer1`. Si no coincide, repite el flujo con la referencia de respaldo.
Los dos resultados aceptados deben vincularse al mismo `template_id` FPT2.

## Autenticación

`create_master_password()` genera sal y semilla, calibra PBKDF2, deriva el
verificador, obtiene el secreto del dispositivo, deriva la clave de envoltura,
crea una clave aleatoria de bóveda y la cifra con AES-GCM. Todos los temporales
se ponen a cero antes de retornar.

`verify_master_password()` deriva y compara el verificador en tiempo constante.
Si coincide, recupera la clave de bóveda. Si falla, incrementa el contador
persistente. El arranque vuelve a cargar ese contador; cinco fallos activan el
bloqueo corto y diez fallos activan el bloqueo largo.

`derive_biometric_key()` solo opera después de aceptar la contraseña y deriva
32 B mediante HKDF-SHA256. Usa la Vault key como IKM, el secreto del dispositivo
de 32 B como salt y `vault/fpm10a/template/v1` como info. El servicio externo
borra esa clave y las plantillas temporales al terminar.

`begin_fingerprint_verification()` abre la ventana biométrica.
`submit_fingerprint_match()` exige dos coincidencias asociadas al mismo
`template_id`. Un fallo o timeout registra intento, bloquea y borra la clave de
bóveda de RAM. La retirada del dedo se exige entre ambas capturas.

`BiometricTemplateStore` administra cuatro sectores de 4096 B en `bio_tpl`.
Cada rol usa un par A/B. La escritura prepara y autentica el slot inactivo antes
de escribir el commit de 16 B; la lectura usa la mayor generación válida y
rechaza empates divergentes.

## EEPROM

`Eeprom24lc512Pair::initialize()` configura los WP como entrada, crea I2C1 y
registra `0x50`/`0x51`. `refresh_health()` sondea ambas direcciones.

`write()` verifica rango, presencia y permiso. Calcula el desplazamiento dentro
de la página y limita cada fragmento a los bytes restantes de una página de 128.
Tras transmitir, `ack_poll()` sondea hasta respuesta o timeout. La dirección de
16 bits se antepone a cada fragmento.

`enable_writes()` lleva WP a nivel bajo mediante salida de drenaje abierto.
`protect()` vuelve el pin a entrada, de modo que el pull-up externo eleva WP.

`AccountRepository` cifra cada registro con AES-GCM, relee antes de confirmar y
ordena los índices para que una pérdida de energía conserve al menos una
generación autenticada. La generación más reciente repara la copia atrasada.

## USB y respaldo

`UsbComposite` presenta HID y CDC. La API de tipeo comprueba conexión, sesión y
confirmación local desde el controlador de producto. Los mapas US y español
latinoamericano convierten caracteres a usos HID.

`RESPALDAR` llama directamente al servicio de sincronización RAW de microSD y
`RESTAURAR MICROSD` realiza la recuperación autenticada desde el primer inicio.
CDC permanece como transporte genérico sin manejadores de archivos de cuentas.
HID escribe credenciales únicamente por su flujo local autorizado.

## Variables sensibles

Las claves usan arreglos de tamaño fijo para evitar copias implícitas. Las
funciones retornan `esp_err_t`; el llamador decide si reintenta, muestra error o
bloquea. `secure_zero()` se aplica en claves, contraseñas editadas y buffers de
sesión cuando termina su uso.

## Abreviaturas

| Abreviatura | Significado |
|---|---|
| ACK | Acknowledgement, respuesta de confirmación |
| CDC | Communications Device Class |
| GCM | Galois/Counter Mode |
| GPIO | General Purpose Input/Output |
| HID | Human Interface Device |
| HMAC | Hash-based Message Authentication Code |
| I2C | Inter-Integrated Circuit |
| NVS | Non-Volatile Storage |
| UART | Universal Asynchronous Receiver/Transmitter |
| WP | Write Protect |
