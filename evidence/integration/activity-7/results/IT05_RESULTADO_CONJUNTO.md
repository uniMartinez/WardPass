# IT-05. Autorización y envío USB HID LATAM

**Resultado conjunto: aprobado.** Se completaron los cinco subcasos funcionales
definidos para la cuenta ficticia PRUEBA2 con el mapa LatinAmericanSpanish.

| Caso | Recorrido evaluado | Resultado comprobado | Veredicto |
|---|---|---|---|
| IT-05A | Cancelación con NO | Sin texto ni eventos recibidos | Aprobado |
| IT-05B | Envío conjunto | Usuario, TAB y contraseña exactos | Aprobado |
| IT-05C | Usuario y VOLVER | Solo usuario; retorno sin enviar contraseña | Aprobado |
| IT-05D | Contraseña por separado | Solo contraseña, sin usuario ni TAB | Aprobado |
| IT-05E | Usuario y autorización posterior de contraseña | Ambos campos consecutivos, sin TAB | Aprobado |

Los cinco casos son recorridos diferentes de autorización y envío, no cinco
repeticiones del mismo procedimiento. Cada uno conserva su archivo `.sr`,
el resultado individual y el registro del receptor. La figura final de IT-05
resume los resultados de recepción utilizados en el documento.

La cancelación registra cero eventos de teclado. Los cuatro recorridos de
envío coinciden exactamente con sus textos esperados, incluidas mayúsculas,
minúsculas, símbolos y presencia o ausencia de TAB. El envío conjunto añade
TAB entre campos; los envíos individuales y el encadenamiento no lo añaden.
Los cuatro envíos terminan con las teclas liberadas y sin pulsaciones repetidas
por tecla retenida en los eventos conservados.

La salida VOLVER posterior al usuario conserva únicamente ese campo en el
receptor. En el recorrido encadenado se registra una pulsación distinta para
autorizar la contraseña después de USUARIO ENVIADO. Los recorridos terminan
en el menú principal, conforme a las pantallas y las observaciones directas.

El cierre comprueba los SHA-256 de las cinco capturas y de sus registros
originales de recepción. También reprocesa los eventos guardados, sin repetir
los ensayos físicos. Todos coinciden con los resultados individuales.

## Alcance de la evidencia

El perfil C registra señales del encoder y comunicaciones I2C de OLED/RTC
y EEPROM. No captura las líneas eléctricas USB. El texto se comprueba en el
receptor del computador, cuyos eventos no identifican por sí solos el
dispositivo de origen. Los relojes del receptor y de la adquisición tienen
inicios independientes y no se representan como sincronizados. La ausencia
de eventos adicionales se limita a cada ventana de observación.

Este resultado cierra IT-05 con el mapa LatinAmericanSpanish utilizado en el
prototipo. No atribuye ensayos a otros mapas de teclado.
