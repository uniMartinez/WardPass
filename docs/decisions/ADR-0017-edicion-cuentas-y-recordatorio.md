# ADR-0017. Edicion de cuentas y recordatorio por operaciones

Fecha: 2026-10-30. Estado: implementado.

## Interfaz y borrador

USUARIO y CONTRASENA siguen primero. Se incorpora EDITAR antes de BORRAR.
EDITAR abre directamente NOMBRE, USUARIO, CONTRASENA, URL, NOTA, GUARDAR
CAMBIOS y DESCARTAR CAMBIOS. No existe una opcion intermedia EDITAR CUENTA.
Los editores reciben valores actuales. Se edita una copia local que se limpia
al salir. URL y nota admiten vacio. Nombre, usuario y clave requieren contenido.

La clave ofrece INTRODUCIR, GENERAR y VOLVER. GENERAR usa el generador vigente
con un selector propio 16..63, inicialmente 20. Doble pulsacion o pulsacion
larga cancela ese selector; no se interpreta como aceptar. Un error del
generador no sustituye la clave anterior del borrador. No cambia el selector
antiguo empleado por ANADIR.

GUARDAR CAMBIOS confirma con NO como opcion inicial. Cuenta sin diferencias
de texto muestra SIN CAMBIOS sin escribir, auditar edicion ni sumar. Se compara
contenido terminado en NUL, no bytes residuales ni timestamps. El exito retorna
al menu de la misma cuenta, EDITAR seleccionado y nombre actualizado. Descartar
retorna a esa cuenta sin publicar el borrador. No se envia HID.

## Escritura y reconciliacion

La edicion usa AccountRepository::write sobre el slot existente, con el formato
cifrado A/B vigente. No utiliza write_new_account ni aumenta account_count.
Se conserva created_at y se actualiza updated_at con esp_timer_get_time, como
el modelo existente: microsegundos desde arranque, no fecha del RTC.

Antes de escribir se persiste un intento de edicion ligado a identidad de
boveda, generacion y slot. Solo se cuenta una publicacion generation+1 con
slot ocupado. La misma generacion con slot ocupado cancela un intento de
edicion no publicado. Las creaciones conservan la regla de slot libre para
el caso no publicado. Una generacion ambigua se conserva como error.

Tras un fallo de escritura o contador se remonta el repositorio y se recarga
el aviso; se lee la cuenta autenticada. Si coincide con el borrador, incluidos
timestamps, se reconoce la publicacion sin repetirla. Si no se publico, el
borrador permanece disponible y GUARDAR CAMBIOS permite reintentar. Mientras
la resolucion siga fallando no se modifican los campos de ese borrador. Salir,
descartar o perder sesion en ese estado limpia la copia local y cierra sesion
para no permitir otra mutacion con un indice incierto. Esto no equivale a
rollback fisico ni conserva un borrador a traves de cortes de alimentacion.

## Persistencia del recordatorio

Se mantiene vault_product/backup_notice, 64 bytes, magic BRM1 e identidad
derivada con el dominio anterior. El campo version pasa a 2; byte14 expresa
intento de edicion, byte15 sigue reservado. Se aceptan registros v1, incluido
intento de creacion pendiente, y se conserva su contador. No se hace conteo
retroactivo. La siguiente escritura usa v2.

Cinco operaciones acumuladas entre creaciones y ediciones guardadas activan
el aviso y el patron LED existente. Editar varios campos y guardar suma una.
Cancelar, descartar, guardar sin cambios y borrado no suman. Solo un respaldo
explicito verificado del snapshot vigente reinicia el contador. No se realizan
escrituras automaticas en microSD. El texto del aviso cambia NUEVAS a CAMBIOS.

## Auditoria y compatibilidad

AccountEdited se agrega como evento18, sin renumerar eventos anteriores.
El detalle vale 0x100 OR mascara: nombre1, usuario2, clave4, URL8, nota16.
Se registra resultado y campos, no valores, nombres de cuentas o contrasenas.
GAU2 conserva tamano y version; se amplia el rango de eventos admitidos por
append y decode. El visor identifica CUENTA EDITADA y presenta leyenda de
campos mas D numerico. El firmware antiguo no reconoce evento18 ni el aviso
v2: volver a una revision anterior requiere evaluar esos datos persistidos;
no se declara compatible una degradacion del firmware.

