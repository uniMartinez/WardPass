# IT-06. Cierre de sesión y bloqueo por inactividad

**Resultado conjunto: aprobado.** Se completaron los dos subcasos previstos,
manteniendo el perfil C y conservando los archivos originales.

| Caso | Recorrido | Resultado comprobado | Veredicto |
|---|---|---|---|
| IT-06A | CERRAR SESION desde el menú | Regreso a GESTOR BLOQUEADO; DESBLOQUEAR solicita CLAVE MAESTRA | Aprobado |
| IT-06B | Sesión sin interacción después de seleccionar ANADIR | Bloqueo automático próximo a 120 s; DESBLOQUEAR solicita CLAVE MAESTRA | Aprobado |

En ambos recorridos, las observaciones directas registran LED verde antes
del cierre o bloqueo y rojo después. Ese cambio se presenta como observaciones
directas, sin atribuir una medición eléctrica del LED al perfil C.

## Medición de inactividad

La captura de IT-06B contiene una duración real de 130,703360 segundos.
Desde la última transición del encoder hasta el inicio de la primera pantalla
en negro transcurren 120.019571 segundos.
Hasta completar GESTOR BLOQUEADO transcurren
120.057018 segundos. Entre las
pantallas completas de ANADIR y GESTOR BLOQUEADO, el intervalo es
120.043785 segundos.

No se registran transiciones de CLK, DT o SW durante la espera hasta el
bloqueo. La pulsación siguiente ocurre después del bloqueo y precede a la
solicitud CLAVE MAESTRA. Así se distingue el cierre automático de una
pulsación manual de cierre.

El firmware define 120.000 ms como tiempo de inactividad, utiliza un timeout
de recepción de eventos de 100 ms y compila FreeRTOS a 100 Hz. Los intervalos
externos observados son próximos a 120 s e incluyen detección y transmisión
de pantalla. No se presentan como lectura directa del tick de vencimiento
ni como exactitud calibrada del temporizador. El detalle de referencias
queda conservado en `results/analisis_IT06B/resultado_IT06B.json`.

## Evidencia conservada

Cada subcaso conserva el archivo `.sr` original y el resultado estructurado.
La consolidación comprueba los SHA-256 de ambas capturas y conserva las
referencias de sus resultados. La figura final representa el cierre manual y
el bloqueo por inactividad descritos en el documento.

Las dos capturas contienen transferencias de pantalla en negro antes de
GESTOR BLOQUEADO y muestran un campo vacío al solicitar CLAVE MAESTRA.
No se registran transacciones en los buses EEPROM de esas adquisiciones.
Las operaciones internas del cierre se explican a partir del firmware;
las capturas no demuestran por sí solas eliminación de claves en RAM ni
constituyen una validación del registro de auditoría.

Este cierre corresponde a los dos casos funcionales aprobados de IT-06.
