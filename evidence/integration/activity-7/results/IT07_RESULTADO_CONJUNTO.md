# IT-07. Coherencia entre cuentas y respaldo A/B

Resultado: **APROBADO. Dos subcasos ejecutados y aprobados.**

| Subcaso | Resultado |
|---|---|
| IT-07A: respaldo con cambios | Publicación de generación 26 en A; 257 bloques escritos y contrastados con su lectura posterior; B conservada. |
| IT-07B: respaldo sin cambios | Generación 26 conservada; 512 bloques de A/B idénticos al resultado anterior; cero escrituras SD. |

En ambos subcasos, las imágenes completas de las EEPROM primaria y réplica coincidieron con la imagen de respaldo vigente. Se comprobaron las comunicaciones, CRC, hashes y estados de OLED, acompañados de observaciones directas. La configuración de ensayo limitó SPI a 1 MHz, conservando los servicios y parámetros criptográficos de la aplicación final.

Los resultados individuales se conservan en
`results/analisis_IT07A/resultado_IT07A.json` y
`results/analisis_IT07B/resultado_IT07B.json`. Las capturas originales están en
`logic-analyzer/IT_07A_respaldo_con_cambios.sr` y
`logic-analyzer/IT_07B_respaldo_sin_cambios.sr`. Este ensayo comprueba la
sincronización y su repetición sin cambios; la restauración de cuentas y las
interrupciones de alimentación corresponden a otros escenarios.
