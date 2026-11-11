# Bloqueo por reintentos y temporizador RTC

Estado: implementado. Conserva los limites documentados de medicion y persistencia.

## Decision

Mantener esperas de 30 s desde cinco rechazos y 900 s desde diez. No incrementar por acceso a la pantalla bloqueada ni extender el plazo por consultar. Un rechazo final biometrico equivale a un intento; pasar a respaldo no suma por si mismo. La maestra correcta sola no reinicia el contador. Dos coincidencias aceptadas reinician a cero. Errores internos, captura, retirada o vencimiento de ventana no se atribuyen a credenciales rechazadas.

La persistencia de vault_auth/failures conserva formato uint32. RAM es el valor vigente durante la alimentacion. Un unico propietario cooperativo reintenta escribir el valor actual con intervalo minimo de un segundo para el mismo estado pendiente. Una nueva actualizacion sustituye la pendiente e intenta guardarse inmediatamente. No hay tareas de reintento paralelas, archivos nuevos de contador, copias extra ni transacciones entre NVS y RTC. Un fallo de escritura no condiciona un acceso valido ni cierra la sesion. Las esperas de UI y notificaciones biometricas atienden mantenimiento; una llamada bloqueante a un controlador puede retrasar el siguiente reintento. Auditoria registra transiciones de error tecnico sin cargar al usuario con su reparacion.

Usar exclusivamente Timer_control 0Eh, Timer 0Fh y los bits de temporizador de Control_status_2 del PCF8563 para conservar espera. Programar 30 a 1 Hz o 15 a 1/60 Hz. TF identifica vencimiento aunque el contador sea periodico. Al arrancar se relee sin reiniciarlo cuando es utilizable. Sin timer utilizable se aplica el plazo completo segun contador recuperado y se intenta armar RTC. Durante la alimentacion manda el plazo monotono del ESP32. Tras reiniciar, la lectura en minutos tiene resolucion de un minuto; el remanente se convierte conservadoramente a milisegundos. No se exigen registros de calendario validos; si STOP, TEST1, TESTC o VL indican un estado no utilizable se aplica respaldo completo. No cambiar fecha, CLKOUT, alarmas o pin INT. No borrar bandera VL automaticamente.

La cancelacion por doble pulsacion solo existe al esperar la primera captura, antes de primera deteccion. GetImage confirma ausencia antes de atender cancelacion en sondeo; cualquier respuesta de imagen diferente de NoFinger cierra la ventana antes de GenerateCharacter. La deteccion cierra la ventana tambien si despues falla la imagen. No vuelve a abrirse al pasar a respaldo. Se mantiene retirada y recolocacion entre muestras y los plazos 30/15/120 s. La cancelacion del editor de texto anterior a biometria conserva su comportamiento.

## Limites aceptados

Los reintentos automaticos no acreditan guardado si no hubo confirmacion antes de perder alimentacion. Un fallo de comunicacion que impida armar el RTC tampoco acredita continuidad del temporizador. Esta implementacion no declara atomicidad entre NVS y RTC ni continuidad de bateria verificada. No modificar politica de ajustes de fecha en este alcance. No prometer disponibilidad ante perdida del material que descifra las cuentas. Compilacion correcta no acredita pruebas de software o hardware.
