# Catálogo de composiciones y estados

Este catálogo describe datos para `UiFrame`. No enumera bitmaps de pantallas
completas.

| Flujo | Cabecera | Cuerpo dinámico | Pie o estado | Recursos opcionales |
|---|---|---|---|---|
| Primer inicio | `CONFIG` | Acción actual y detalle | etapa de provisión | spinner |
| Preparar bóveda | `CONFIG` | EEPROM y dirección o estado | progreso | spinner |
| Proteger FPM10A | `CONFIG` | acción y resultado | instrucción | huella o spinner |
| Enrolar huella | `CONFIG` | instrucción y muestra | fase 1/2 | huella animada |
| Mapa USB | `CONFIG` | mapa actual y siguiente | selección | texto `USB` |
| Bloqueado | `GESTOR` | desbloquear y recuperación | estado | bloqueo |
| Editor de texto | título del campo | valor y carrusel de caracteres | `1X-OK 2X-MENU H-DEL` | ninguno |
| Acciones del editor | `ACCIONES` | fila vacía y carrusel anterior/actual/siguiente | `1X-OK 2X-VOLVER` | ninguno |
| Clave maestra | `CLAVE` | valor oculto y carácter actual visible | atajos del editor | ninguno |
| Verificación biométrica | `SEGUNDO FACTOR` | instrucción y fase | coincidencia 1/2 | huella animada |
| Retirar dedo | `HUELLA` | instrucción y repetición | estado | huella animada |
| Bloqueo temporal | `ACCESO DENEGADO` | tiempo restante y fallos | cuenta regresiva | advertencia |
| Menú principal | `MENU` | opción actual y siguiente | posición o ayuda | bloqueo opcional |
| Lista de cuentas | `CUENTAS` | cuenta actual y siguiente | posición | ninguno |
| Acciones de cuenta | nombre de cuenta | acción actual y siguiente | posición | ninguno |
| Nueva cuenta | `NUEVA CTA` | campo y valor editado | instrucción | ninguno |
| Generar clave | `GENERAR CLAVE` | longitud y valor | selección | ninguno |
| Clave visible | `CLAVE VISIBLE` | fragmento o cuenta regresiva | tiempo restante | advertencia opcional |
| Respaldo | `RESPALDO` | código o estado CDC | progreso transmitido | USB |
| Restauración | `RESTAURAR` | estado CDC | progreso recibido | USB |
| Diagnóstico | `DIAGNOSTICO` | subsistema y resultado | posición | advertencia o confirmación |
| Recuperación | `RECUPERACION` | pregunta y opciones | selección | advertencia |

## Reutilización

Una misma composición sirve para múltiples estados porque los campos del cuadro
se calculan en el momento. Por ejemplo, primer inicio y protección del FPM10A
usan la misma retícula y cambian únicamente título, líneas, pie, icono, progreso
o fase.

## Regla para estados nuevos

Un estado nuevo debe intentar expresarse primero con campos existentes. Se crea
un componente nuevo solo cuando la diferencia es geométrica y recurrente. No se
agrega un bitmap completo para resolver únicamente una variación de texto.
