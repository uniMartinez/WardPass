# Analisis de IT-01: autenticacion y apertura de la boveda

## Procedencia y metodo

- Archivo original: `logic-analyzer/IT-01.sr`.
- SHA-256: `6d9cfbc5c12fe0915f103090d41fc7df1e2c61d04d6b814210f8c4fd2a4411d7`. El original se conserva sin cambios.
- 100.000.000 muestras; 4.000.000 muestras/s; duracion 25,000000 s.
- El archivo no conserva el ajuste del disparo ni identifica el binario instalado.
- Decodificacion offline de los canales etiquetados en el archivo, con Python,
  NumPy y Pillow ya disponibles. No se abrieron puertos ni se realizaron ensayos
  nuevos sobre el prototipo. Las comprobaciones sinteticas del decodificador son
  autocontroles del analizador, no casos adicionales del proyecto.
- UART contrastada con `fpm10a.cpp` y `fpm10a_protocol.cpp`; I2C decodificado por
  START/STOP y flancos de SCL. Las pantallas son reconstrucciones de los bytes
  transmitidos a la OLED, no fotografias ni capturas de la ventana de PulseView.

## Canales efectivos del archivo

| Canal | Etiqueta |
|---|---|
| D0 | RX |
| D1 | TX |
| D2 | SCL EEPROM |
| D3 | SDA EEPROM |
| D4 | SCL OLED/RTC |
| D5 | SDA OLED/RTC |
| D6 | Etiquetado SW; sin utilizar, según las observaciones directas |
| D7 | SW del encoder, según las observaciones directas |

Se siguio esta asignacion de canales durante el analisis.
Los tipos de paquete observados confirman comandos en TX y respuestas en RX.

## Resultados UART

- 57.600 baudios, 8N1: 2.431 bytes en TX y 776 en RX; cero errores de trama en
  los bytes decodificados con muestreo al centro de bit.
- TX: 63 comandos y 12 paquetes de datos; RX: 63 respuestas ACK.
- Las 138 tramas completas tienen cabecera reconocida y checksum correcto.
- Preparacion: VerifyPassword, ReadSystemParameters y DownloadCharacter,
  cada uno con ACK 0x00. VerifyPassword aqui verifica la credencial del sensor;
  NO es la verificacion PBKDF2 de la contrasena maestra.
- Dos capturas GetImage con resultado 0x00; dos GenerateCharacter con 0x00;
  dos Match con 0x00, puntuaciones 118 y 45.
- 54 respuestas 0x02 a GetImage corresponden a ausencia de dedo segun el
  controlador. No se contabilizan como 54 fallos de autenticacion.
- No hay comandos de guardar plantilla, registrar modelo, vaciar base,
  borrar plantilla ni cambiar contrasena del sensor en la captura.
- La transferencia DownloadCharacter carga la referencia en un buffer del
  sensor; no equivale a guardar una huella nueva en su base de datos.

## Secuencia temporal

Todos los tiempos se refieren al inicio del archivo, no al comienzo del desbloqueo.

| Tiempo (s) | Evento |
|---:|---|
| 0,000000 | Comando VerifyPassword del sensor |
| 3,073211 | Comienza ACK de la primera comparacion: 0x00, puntuacion 118 |
| 5,081514 | Comienza ACK de la segunda comparacion: 0x00, puntuacion 45 |
| 5,101365 | Termina envio de pantalla HUELLA ACEPTADA / DOS MUESTRAS COINCIDEN |
| 5,102285 | Comienza acceso a EEPROM |
| 5,482719 | Terminan las primeras lecturas de ambas EEPROM |
| 5,535698 | Termina envio de MENU PRINCIPAL |
| 12,112326 | Termina envio del menu de PRUEBA2 |
| 13,654234 | Termina envio de USUARIO / usuario2 |
| 19,650298 | Termina envio de CLAVE VISIBLE con la clave ficticia esperada |

El periodo anterior a la comunicacion UART no esta registrado. Esta captura no
mide la duracion de PBKDF2 ni el tiempo total desde la confirmacion de la clave.

## EEPROM e I2C compartido OLED/RTC

- 42 transacciones EEPROM: 21 fases W de posicionamiento de direccion y 21
  fases R, cada una de 512 bytes. Se leyeron 10752 bytes en total.
- Lecturas: 0x50 = 17; 0x51 = 4.
- Datos escritos en memoria en estas fases W: 0 bytes. Escribir la
  direccion interna antes de una lectura no es escribir una cuenta.
- Cero NACK de direccion y cero NACK de datos en fases W.
- Las 21 lecturas terminan con NACK del maestro en su ultimo byte y STOP,
  terminacion prevista para esas lecturas.
- Bus OLED/RTC: 72 transacciones a 0x3C y 10 a 0x51; cero NACK de direccion.
  0x51 en este bus corresponde al RTC configurado por el controlador, distinto
  de la EEPROM 0x51 del otro bus.
- Estas transacciones no prueban por si solas que todos los registros de ambas
  EEPROM sean identicos ni certifican el reloj o la integridad AES-GCM.

## Reconstruccion de la interfaz

24 actualizaciones OLED completas de 512 bytes fueron reconstruidas como imagen
128 x 32. Se observo referencia lista, primera muestra, comparacion, retirada,
segunda muestra, huella aceptada, menu principal y consulta de PRUEBA2.

Se compararon exactamente los pixeles enviados con los glifos del firmware:

- MENU PRINCIPAL: coincidencia exacta.
- PRUEBA2: coincidencia exacta.
- usuario2: coincidencia exacta.
- WCP@9rV?mb$H9EVxnkmk: coincidencia exacta; credencial ficticia autorizada.

Estas verificaciones acreditan el contenido transmitido a la pantalla, no su
emision fisica de luz ni una fotografia del montaje.

## Pulsador y alcance del veredicto

El canal etiquetado SW (D6) permanece alto durante los 25 s y no se utiliza.
Las observaciones directas identificaron D7 como la sonda SW del encoder. D7 presenta 14
transiciones: siete intervalos en nivel bajo. Para este análisis, D7 corresponde
a la sonda SW; las etiquetas y muestras del archivo original se conservan.

Resultado del analisis digital: la secuencia capturada contiene las dos
comparaciones aceptadas, accesos a ambas EEPROM y la transmision del menu y
los datos ficticios esperados de PRUEBA2. Se identifican ademas las pulsaciones
en D7 conforme a la conexión identificada mediante observaciones directas.

Resultado de IT-01: **APROBADO** para la secuencia digital y la consulta descritas. El tramo previo a UART no está incluido en la captura. El LED no fue capturado; sus estados se documentan mediante observaciones directas en IT-06A e IT-06B.

## Archivos de revision

- `summary.json`: parametros y recuentos.
- `uart_exchanges.csv` y `uart_exchanges.json`: comandos y respuestas correlacionadas.
- `uart_packets.json`: tipos, tiempos y checksums, sin publicar plantillas ni credenciales del sensor.
- `i2c_eeprom.json` y `i2c_oled.json`: transacciones.
- `comprobacion_textos_oled.json`: comparaciones exactas de pixeles.
- `IT01_comunicaciones.png` / `.svg`: figura derivada de las muestras originales.
- `IT01_pantallas_reconstruidas.png`: seleccion de ocho pantallas transmitidas.
