# IT-08. Recuperación autenticada y persistencia

Resultado: **4 casos ejecutados, 4 aprobados y 0 fallidos**.

Un caso corresponde a un escenario con entradas, acciones y resultado esperado propios. Las capturas auxiliares de inicialización y las comprobaciones posteriores forman parte del mismo caso, no aumentan su recuento.

| Caso | Escenario evaluado | Resultado |
|---|---|---|
| IT-08A | Contraseña maestra incorrecta y clave de recuperación correcta. | Rechazo con ESP_ERR_INVALID_CRC y DATOS NO HABILITADOS, sin transacciones EEPROM ni escrituras de microSD. Aprobado. |
| IT-08B | Contraseña correcta y clave de recuperación de formato válido con un símbolo alterado. | Rechazo con ESP_ERR_INVALID_CRC y DATOS NO HABILITADOS, sin transacciones EEPROM ni escrituras de microSD. Aprobado. |
| IT-08C | Ambos secretos correctos en el destino sin configurar. | Restauración de A, generación 26; escritura y lectura posterior de los 65.536 bytes de cada EEPROM coincidentes con la imagen seleccionada; enrolamientos locales, LATAM y acceso a 14 cuentas. Aprobado. |
| IT-08D | Reinicio después de completar la restauración. | Arranque bloqueado, autenticación, cuatro campos iguales, 14 registros primarios y cuatro índices conservados, diagnóstico y cierre correctos. Aprobado. |

La aplicación de ensayo conservó los servicios y parámetros criptográficos del producto, con SPI limitado a 1 MHz para la adquisición a 8 MHz. Al terminar, la aplicación final fue restituida con verificación de escritura. Las observaciones directas confirmaron arranque, desbloqueo y cierre sin errores. El bloque físico IT-08 está cerrado.

## Evidencias

- `results/analisis_IT08A/resultado_IT08A.json`: rechazo de contraseña incorrecta.
- `results/analisis_IT08B/resultado_IT08B.json`: rechazo de clave de recuperación incorrecta.
- `results/IT08C_resultado_conjunto.json`: restauración y acceso.
- `results/analisis_IT08D/resultado_verificacion.json`: persistencia posterior.

Los resultados distinguen transacciones decodificadas, comparación de bytes,
CRC y hashes, estados enviados a OLED y observaciones directas. Este recorrido
físico no incluye cortes durante escritura ni corrupción deliberada de las
ranuras. No se atribuye una verificación HMAC externa a las comparaciones de
captura.
