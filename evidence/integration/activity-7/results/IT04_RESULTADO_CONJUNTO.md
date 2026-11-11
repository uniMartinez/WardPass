# IT-04. Persistencia después de reiniciar

**Resultado: aprobado.** Un ensayo de persistencia, realizado en dos etapas
y con dos capturas, comprobó la conservación de IT7_NORMAL y del inventario.

| Comprobación | Antes y después del reinicio |
|---|---|
| Cuatro campos de IT7_NORMAL | Coincidencia exacta en las líneas de OLED |
| Cantidad de cuentas | 14 |
| Registros de la memoria principal | Catorce SHA-256 idénticos |
| Slots de índice de ambas EEPROM | Cuatro contenidos idénticos |
| Índice de mayor generación | 25, con 14 cuentas |
| Diagnóstico | EEPROM P:OK R:OK y REPLICA SINCRONIZADA |
| Acceso posterior al arranque | GESTOR BLOQUEADO, solicitud de CLAVE MAESTRA y menú tras autenticación |
| Estado final | GESTOR BLOQUEADO |
| Escrituras de datos en EEPROM durante ambas capturas | Cero bytes |

La captura previa tiene SHA-256 `2e99d8dafb4edbb540e4d96b3f71c9bcb1755087707f32f13ed49ba973812d52` y la posterior
`e09b897e9d465b599bfe7b7bcacea902d18490ac2c5583f5845b3414ea297cb0`. Ambos originales y la referencia previa se conservan
sin modificaciones. Los cuatro campos se contrastan como líneas completas,
no como prefijos. Las figuras comparativas contienen datos ficticios.

El diagnóstico también conserva CTA 14 G 64 P 0. G y P son cantidades de
registros de auditoría guardados y pendientes; no representan la generación
de cuentas. La generación de encabezado 24 del slot alterno no se confunde
con el índice de generación 25 y el inventario actual de 14 cuentas.

El reinicio normal por USB y el comportamiento esperado se documentan con
el procedimiento y las observaciones directas. La captura posterior registra
el arranque bloqueado, la solicitud de autenticación y la consulta de datos.
No se presenta como medición directa de tensión ni como interrupción durante
una escritura. Tampoco se atribuye a estas capturas una validación de SPI a
1 MHz o de recuperación microSD.

## Evidencias

- `logic-analyzer/IT_04A_estado_antes_reinicio.sr`: estado previo.
- `logic-analyzer/IT_04B_estado_despues_reinicio.sr`: estado posterior.
- `results/analisis_IT04A/referencia_antes_reinicio.json`: referencia estructurada.
- `results/analisis_IT04B/resultado_IT04B.json`: resultado posterior.
- `results/analisis_IT04B/comparacion_antes_despues.json`: hashes y comprobaciones.
- `results/IT04_resultado_conjunto.json`: cierre del ensayo con dos etapas.

Los registros de cuenta se leen de la memoria principal y los slots de índice
de ambas memorias. El alcance no se amplía a una lectura completa de todos
los registros de la réplica. Las imágenes son reconstrucciones de I2C, no
fotografías ni capturas de PulseView.

IT-04 queda cerrado con un ensayo funcional aprobado.
