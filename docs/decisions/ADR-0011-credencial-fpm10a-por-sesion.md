# ADR 0011 Credencial FPM10A por sesion

Fecha: 2026-10-15, America/Bogota.
Estado: implementado en software. Identificador: FW-2026-10-15-05.

## Contexto

El historial registra perdida de la contraseña UART del FPM10A ensayado tras
corte total, con persistencia de su slot 0. La arquitectura actual conserva
plantillas FPT2 cifradas en bio_tpl y usa UpChar/DownChar/Match. No obstante,
el controlador conservaba el bloqueo por contraseña pendiente, el rechazo de
desincronizacion al desbloquear y el borrado asociado a reanudar ese estado.

El procedimiento acepta primero la clave maestra, prepara la credencial UART de la sesion,
conservar bio_tpl ante perdida de esa credencial y exigir doble Match antes
de abrir la boveda. Esto no acredita persistencia ni identidad del sensor.

## Decision

- CONFIG_VAULT_FPM10A_SESSION_COMPATIBILITY tiene default n en el componente.
  El perfil de este producto y los bancos de enrolamiento/autenticacion la
  habilitan expresamente en sdkconfig.defaults. El sdkconfig principal tambien.
- En ese perfil initialize() configura UART y carga el diario, pero difiere
  VerifyPwd, la sonda de fabrica y SetPwd hasta PasswordAccepted. ready() ya
  no debe interpretarse como sensor autenticado; existe external_session_ready().
- prepare_external_session(AuthenticationService) revoca primero el permiso
  anterior y rechaza estados distintos de PasswordAccepted. Vuelve a cargar
  el diario y ejecuta la politica comun session_credentials.hpp.
- Prueba primero pending y despues password conocidos. Si ninguno responde,
  prueba fabrica y solo si responde reaplica la clave conocida con SetPwd y
  VerifyPwd. No cambia una clave conocida por otra aleatoria.
- Si no hay credencial, genera una no nula y persiste pending, has_pending y
  pending_ok=0 ANTES de SetPwd. Esto conserva una ruta conocida si se reinicia
  solo el ESP mientras el sensor permanece alimentado. Un fallo de diario,
  SetPwd o verificacion no habilita external_session_ready().
- pending_ok indica verificacion, no supervivencia a un corte. No se promueve
  pending a password ni se eliminan credenciales heredadas automaticamente.
  El modo estricto sigue tratando pending como bloqueo; no se certifica el
  modo estricto por usar antes el perfil de compatibilidad.
- El permiso es volatil y se revoca al cerrar la sesion local. La preparacion
  vuelve a verificar la credencial despues de aceptar la clave maestra en
  cada desbloqueo. Las operaciones biometricas UART y ambos servicios externos
  comprueban la puerta de sesion.
- provision_device_password() no permite SetPwd sin autenticacion en el perfil
  compatible: devuelve ESP_ERR_NOT_SUPPORTED; consumidores externos usan la
  nueva API. Sondas de diagnostico historicas de contraseña son incompatibles
  en Kconfig con este perfil. Ganchos de prueba siguen deshabilitados en producto.

## Integracion y operaciones destructivas

ProductController prepara la misma sesion en alta/migracion, reanudacion,
desbloqueo y recuperacion. Reanudar SensorSecured/PrimaryBiometricEnrolled
ya no borra bio_tpl ni vuelve a SensorSecured por desincronizacion UART.
El desbloqueo conserva el orden clave maestra, UART, referencia FPT2,
doble Match del mismo template_id y montaje del repositorio.

El borrado de biblioteca interna y bio_tpl sigue existiendo para el alta o
migracion inicial y para la recuperacion DESTRUCTIVA solicitada mediante
contraseña maestra y dos confirmaciones. Esta ultima vuelve a pedir la clave
maestra tras el reinicio; la marca recovery_pending no autoriza por si sola
preparar UART. No se convierte una perdida UART en una orden de recuperacion.

Los dos bancos usan prepare_external_session() despues de aceptar su clave
sintetica. Sus resultados no sustituyen una regresion fisica del controlador.

## Limite de seguridad aceptado

La respuesta a la contraseña de fabrica no acredita la identidad fisica del
sensor. El perfil de parametros FPM10A tampoco contiene una identidad unica.
No se añade cifrado UART, MAC de respuestas ni resistencia a suplantacion de
Match por un atacante que intervenga el enlace. SetPwd/VerifyPwd son control
de comandos, no un canal criptografico autenticado. Se mantiene ese limite
de confianza fisica, ademas del cifrado de plantillas almacenadas.

No se programan eFuses, no se habilitan Secure Boot/Flash Encryption/NVS
Encryption y no se cambia el pinout, el formato FPT2 ni sus plazos biometricos.
