# Auditoria persistente del producto

El componente conserva un registro circular de 64 eventos, sin texto libre,
contrasenas, nombres de cuentas, claves o plantillas. El acceso se realiza desde
una sola tarea. CRC32 detecta errores accidentales; no es HMAC ni prueba de
autenticidad.

## Persistencia y migracion

NVS, namespace vault_audit. ring es el bloque V1 anterior y se conserva sin
modificar. La revision escribe ring_v2 y lo prefiere cuando existe. Si solo
existe ring, admite el ABI anterior de 1552 bytes, entradas de 24 bytes,
GAUD/version1 y metadatos validos. Copia las entradas sin inventar fechas y
registra el arranque. No interpreta otros ABI como si fueran compatibles.

La comprobacion del legado es estructural: el formato V1 no incluia CRC propio.
Un ring_v2 invalido bloquea la escritura de auditoria, incluso si existe ring;
no se recurre silenciosamente a una instantanea antigua.

initialize debe ejecutarse despues de nvs_flash_init. append antes de una carga
valida devuelve ESP_ERR_INVALID_STATE y no abre NVS para escritura. Una segunda
initialize sobre una instancia cargada tampoco escribe. El producto inicializa
auditoria antes del hardware y mantiene separado su error del resultado de la
operacion principal. Si no puede cargarla, conserva el original, muestra estado
no disponible en diagnostico y cuenta eventos omitidos durante ese arranque.
La autenticacion del usuario conserva sus propias validaciones.

Cada append actualiza RAM e intenta guardar el bloque completo. Solo un
nvs_set_blob seguido de nvs_commit con ESP_OK marca esas entradas guardadas.
Ante error quedan pendientes y pueden incluirse en el siguiente guardado o en
flush explicito. Guardado significa confirmacion de la API, no una lectura
fisica independiente. Si 64 pendientes se llenan, el siguiente reemplaza el
mas antiguo y aumenta overwritten_pending, contador volatil por arranque.
Los cortes pierden los pendientes que no llegaron a guardarse. Los contadores
saved_count y pending_count describen la ventana actual en RAM, no el total
historico ni la copia anterior completa que podria permanecer en Flash.

## Formato V2

2072 bytes exactos. Enteros little endian, resultado int32 representado por sus
32 bits. El codec no guarda padding de estructuras C++. Cabecera de 24 bytes
y 64 entradas de 32 bytes. CRC32 IEEE reflejado, polinomio EDB88320,
inicio FFFFFFFF y complemento final, calculado sobre los 2072 bytes con el
campo CRC a cero. El decodificador comprueba tamano, version, CRC, limites,
orden parcial, eventos, campos reservados y calendario de entradas ocupadas.

| Cabecera y desplazamiento | Contenido |
| --- | --- |
| 0 a 3 | GAU2 |
| 4 a 5 | Version 2 |
| 6 a 7 | Numero de entradas ocupadas de 0 a 64 |
| 8 a 9 | Siguiente posicion de escritura de 0 a 63 |
| 10 a 11 | Reservado cero |
| 12 a 15 | Numero de arranque |
| 16 a 19 | CRC32 |
| 20 a 23 | Reservado cero |

| Entrada y desplazamiento relativo | Contenido |
| --- | --- |
| 0 a 7 | Milisegundos monotonos desde arranque |
| 8 a 11 | Numero de arranque |
| 12 a 15 | Resultado esp_err_t int32 |
| 16 a 17 | Codigo de detalle dependiente del evento |
| 18 | Evento de 1 a 17 |
| 19 | Fecha valida 0 o 1 |
| 20 a 21 | Ano de 2000 a 2099 |
| 22 a 26 | Mes dia hora minuto segundo |
| 27 a 31 | Reservado cero |

## Recuperacion explicita del historial

No se reinicia por lectura fallida o formato inesperado. Reintentar guardado
ejecuta flush si la instancia esta cargada o initialize si aun no lo esta.
Un formato invalido requiere dos confirmaciones locales para reset_explicit.
Si existe ring_v2, primero conserva sus bytes exactos en bad_v2 y confirma esa
escritura. Solo entonces prepara un registro nuevo con LogReset. Si bad_v2
contiene otra copia distinta, falta espacio, falla NVS o la copia supera
16384 bytes, rechaza el reinicio sin sustituir ring_v2. Si bad_v2 ya coincide,
lo reutiliza. Un ring legado invalido permanece en ring y el nuevo usa ring_v2.
No se elimina ningun namespace ni se formatea NVS para recuperar auditoria.

Una interrupcion despues del archivo y antes del nuevo registro puede dejar
la copia original y el archivo; otro intento explicito conserva esa evidencia.
Un error del ultimo guardado deja el nuevo registro pendiente en RAM y admite
flush, conservando el original archivado. No se ofrece reinicio de logs validos.

## Tiempo y consulta

El arranque inicial se registra antes de inicializar OLED/I2C y queda sin fecha
RTC. Despues se instala un proveedor de solo lectura que usa el bus existente
OLED/RTC, direccion 51h. Rechaza STOP, TEST1, TESTC, VL, BCD/calendario invalidos
y C distinto de cero. C=0 corresponde a la convencion de ajuste ya implementada
2000..2099. No ajusta el reloj ni controla COT/INT. Si falla RTC, el evento
conserva arranque y tiempo monotono, con SIN FECHA VALIDA. No se comprueba
sincronizacion con un reloj externo y no se reconstruyen fechas anteriores.

DIAGNOSTICO mantiene las pantallas de hardware y despues abre LOGS. VER LOGS
muestra el mas reciente primero; giro horario va hacia mas antiguos, giro
antihorario hacia mas nuevos. Pulsar cambia entre evento y resultado, fecha,
arranque y milisegundos, detalle y resultado hexadecimal. Pulsacion larga sale.
El visor usa el control de sesion existente y termina ante cierre o timeout.
GUARD y PEND indican el estado de esa entrada. ESTADO muestra contadores,
ultimo error, eventos omitidos y pendientes reemplazados en este arranque.

## Catalogo y limites

Los eventos 1 a 13 mantienen valores anteriores. Los nuevos son SecretRevealed
14, SensorPrepared 15, VaultMountFailed 16 y LogReset 17. HID distingue combinado
10, usuario 11 y contrasena 12 en detail_code; cuenta normal 20 y rapida 21;
respaldo escrito 30 y sin cambios 31. Rechazo por maestra 1 y por huella 2.
MirrorRepaired usa mascara P=1 y R=2 del ultimo mount y solo marca una copia
despues de synchronize_copy con ESP_OK. El resultado original sigue separado.
Los registros anteriores con detalle cero se identifican como legados.

No se cambia cifrado NVS, eFuses, particiones, protocolo HID, huellas, cuentas,
formato de respaldo microSD o politica de autenticacion. La microSD no incluye
este historial. No se implementa exportacion USB. Las escrituras siguen siendo
sincronicas; no se ha medido latencia, desgaste o consumo de pila en hardware.
