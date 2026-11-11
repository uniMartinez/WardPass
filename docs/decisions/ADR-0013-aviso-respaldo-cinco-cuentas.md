# ADR 0013 Aviso de respaldo tras cinco cuentas nuevas

Fecha: 2026-10-29. Identificador: FW-2026-10-29-64. Estado: implementado en fuentes.

## Decision

Contar las altas de cuentas normales y rapidas desde el ultimo respaldo microSD verificado. Umbral fijo de cinco. Mostrar RESPALDO PENDIENTE con RESPALDAR AHORA y MAS TARDE despues del aviso de cuenta guardada y de limpiar el objeto temporal con secretos. Volver a ofrecerlo tras cada alta posterior y una vez al abrir cada sesion, sin repetirlo en cada redibujado del menu.

No escribir automaticamente en la tarjeta. RESPALDAR AHORA llama al menu RAW existente y conserva sus confirmaciones. Una sincronizacion explicita satisfactoria de la generacion montada reinicia el contador, incluso si informa MICROSD SIN CAMBIOS o si aun no se alcanzo el umbral. Cancelar, aplazar o fallar no lo reinicia. Borrar cuentas no descuenta altas. No se cuentan modificaciones, borrados, cancelaciones ni intentos no publicados como nuevas cuentas.

## Persistencia y cortes

Nuevo blob de 64 bytes en el namespace existente vault_product, clave backup_notice. Formato BRM1 little endian, version 1, longitud, contador uint32, indicador y posicion de alta en curso, generacion anterior uint64, identidad de boveda de 32 bytes, reservas en cero y CRC32 IEEE. No contiene nombre, usuario, contrasena, fecha ni claves. El CRC detecta errores de formato; no autentica criptograficamente este estado de conveniencia.

La identidad procede de HMAC SHA256 con la Vault key autenticada y la etiqueta de dominio vault-backup-reminder-v1. Se calcula despues de montar el repositorio, sin conservar la clave en el recordatorio. La primera incorporacion de esta funcion empieza en cero y no reconstruye altas anteriores. Una identidad distinta, procedente de otra boveda autenticada, inicia un contador nuevo.

Antes de llamar a repository.write para un slot libre, se confirma en NVS una intencion con slot y generacion anterior. Tras publicar la cuenta, se confirma en un solo blob el incremento y la retirada de la intencion. No se cambia el formato GIDX, los registros de cuentas, el formato RAW o la tabla de particiones. Se agregan dos consultas de solo lectura de los metadatos del indice montado.

Tras un corte, el siguiente desbloqueo monta y autentica el repositorio antes de reconciliar. Misma generacion y slot vacio cancela la intencion sin incrementar. Generacion siguiente y slot ocupado incrementa una vez. Una generacion o combinacion distinta conserva el blob y devuelve un error; no se adivina si hubo un alta. Una publicacion parcial en EEPROM puede haber creado una cuenta recuperable aunque la operacion anterior informara error; se cuenta solo si el montaje posterior confirma su publicacion.

Ante un fallo de escritura de cuenta o de la transaccion del contador, se solicita desbloquear nuevamente y se cierra la sesion antes de permitir otras mutaciones. La cuenta ya guardada no se reporta como fallida si solo fallo la confirmacion del contador. Los errores de seguimiento se muestran separados y mantienen una indicacion conservadora de respaldo pendiente. Si el blob es invalido, no se reemplaza silenciosamente: el usuario puede reintentar el desbloqueo ante un fallo transitorio o hacer un respaldo explicito verificado para reiniciar este estado. La consulta de cuentas no se bloquea por un error del recordatorio; las nuevas altas requieren preparar correctamente su intencion.

Si el respaldo se verifica pero falla el reinicio del contador en NVS, se muestra AVISO NO GUARDADO y RESPALDO VERIFICADO. El aviso en RAM sigue activo. Un fallo de commit puede haber aplicado o no el blob; la siguiente carga reconsulta NVS. No se ejecuta un reintento automatico.

## Indicacion RGB

Con sesion activa y aviso pendiente, el LED produce amarillo nominal durante 200 ms, verde 200 ms, amarillo 200 ms y verde 4400 ms, repitiendo cada cinco segundos. Amarillo en el LED de anodo comun utiliza rojo y verde activos a nivel bajo. El temporizador esp_timer despierta cada 50 ms y solo actualiza GPIO; no introduce esperas en el flujo del encoder, OLED o HID.

El estado bloqueado o error conserva rojo; autenticacion y la operacion microSD tienen azul prioritario; apagado conserva todos los canales apagados. La indicacion pendiente se retoma al volver a SessionActive. La retirada del aviso devuelve verde continuo. Un portMUX serializa los cambios de estado y los callbacks para que el recordatorio no sobrescriba un estado prioritario en una carrera. Los plazos son nominales, con actualizacion cada 50 ms y planificacion del sistema; no son mediciones fisicas.

El pie del aviso informa el numero de cuentas nuevas y 2 AMARIL. Un error de seguimiento muestra AVISO SIN GUARDAR en lugar de presentar un contador como confirmado. La funcion no configura automaticamente la recuperacion si se eligio OMITIR durante el alta: el menu existente puede informar RECOVERY NO ACTIVA y el aviso permanece.
