# Visor de usuario y clave en el menu de cuenta

Estado: implementado.

## Decision

Las primeras opciones de cuenta son USUARIO y CONTRASENA. USUARIO muestra directamente el valor, sin confirmacion o temporizador de revelado. El encoder recorre paginas de 20 posiciones y una pulsacion sale. CONTRASENA conserva MOSTRAR CLAVE? con NO predeterminado; SI muestra CLAVE VISIBLE, valor, PAG n/m y CIERRA EN 00:30 decreciente. Limite absoluto de 30 segundos, sin reinicio al navegar. Paginas automaticas cada dos segundos y navegacion manual.

Al cerrar usuario o vencer/salir de clave se limpia la pantalla y vuelve al menu de la misma cuenta, con opcion seleccionada conservada. No se vuelve a buscar o descifrar otra cuenta para esa continuacion. Al abandonar la cuenta se limpia la estructura en RAM, incluida lectura seleccionada que devuelve error. El cierre de sesion tiene prioridad sobre el retorno a la cuenta: si vence inactividad o llega Logout/InactivityTimeout, termina visualizacion y retorna al flujo de bloqueo normal.

El visor atiende mantenimiento cooperativo de autenticacion y usa la misma referencia last_activity de sesion. Redibujar no simula actividad. Giro/pulsacion atienden actividad normal; el tiempo de clave permanece fijo. Usuario permanece hasta salir o terminar sesion; no se extiende indefinidamente una sesion sin actividad.

Las opciones siguientes son ESCRIBIR HID, ESCRIBIR USUARIO, ESCRIBIR CONTRASENA, BORRAR, VOLVER. HID y borrado conservan sus confirmaciones y retorno anterior al menu principal. Visualizar no envia datos USB o modifica cuentas. El evento SecretRevealed se conserva para clave; mostrar usuario no se registra como revelacion de secreto. No se altera formato de auditoria, cuenta de 464 bytes, EEPROM, respaldo o claves.
