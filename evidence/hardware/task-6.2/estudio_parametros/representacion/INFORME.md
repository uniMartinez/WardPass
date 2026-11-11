# Comparacion automatica PBKDF2 PSA a 240 MHz

Se completaron cuatro perfiles, cuatro cantidades de iteraciones y tres mediciones por combinacion: 48 muestras fisicas. Las 48 salidas coincidieron con las referencias independientes; los cuatro controles de vector conocido aprobaron y los contadores ITS fueron cero.

| Perfil | SHA | Aplicacion | mbedTLS |
|---|---|---|---|
| A | Hardware | -Og | -Os |
| B | Software | -Og | -Os |
| C | Hardware | -O2 | -O2 |
| D | Software | -O2 | -O2 |

| Perfil | Iteraciones | n | Media (s) | Minimo (s) | Maximo (s) | Claves correctas |
|---|---:|---:|---:|---:|---:|---:|
| A | 100000 | 3 | 8.806 | 8.805 | 8.807 | 3/3 |
| A | 175000 | 3 | 15.410 | 15.409 | 15.412 | 3/3 |
| A | 300000 | 3 | 26.414 | 26.411 | 26.420 | 3/3 |
| A | 600000 | 3 | 52.832 | 52.821 | 52.841 | 3/3 |
| B | 100000 | 3 | 9.612 | 9.612 | 9.612 | 3/3 |
| B | 175000 | 3 | 16.820 | 16.820 | 16.820 | 3/3 |
| B | 300000 | 3 | 28.834 | 28.834 | 28.834 | 3/3 |
| B | 600000 | 3 | 57.668 | 57.668 | 57.668 | 3/3 |
| C | 100000 | 3 | 8.131 | 8.130 | 8.132 | 3/3 |
| C | 175000 | 3 | 14.228 | 14.228 | 14.228 | 3/3 |
| C | 300000 | 3 | 24.390 | 24.390 | 24.390 | 3/3 |
| C | 600000 | 3 | 48.782 | 48.781 | 48.783 | 3/3 |
| D | 100000 | 3 | 9.555 | 9.555 | 9.555 | 3/3 |
| D | 175000 | 3 | 16.721 | 16.721 | 16.721 | 3/3 |
| D | 300000 | 3 | 28.665 | 28.665 | 28.665 | 3/3 |
| D | 600000 | 3 | 57.329 | 57.329 | 57.329 | 3/3 |

![Comparacion de las medias medidas](comparacion.svg)

Se mantuvieron la contrasena ficticia indicada, sal de 16 bytes y salida de 32 bytes. Se cronometro la llamada completa del servicio PSA. La seleccion de optimizacion incluye tanto la aplicacion como mbedTLS en C y D; A frente a C y B frente a D describen el efecto conjunto de esos cambios.

La opcion SHA del SDK tambien condiciona la inclusion del controlador HMAC transparente asociado. Esta comparacion corresponde a las configuraciones completas del SDK, no a un ensayo aislado de una unica instruccion del chip.

No se asigno un limite temporal de usabilidad ni se selecciono automaticamente un coste. La correccion de estas derivaciones no certifica un nivel de resistencia a ataques. Los porcentajes conservados en comparacion.json son reducciones de tiempo respecto al perfil de referencia y pueden ser negativos.

Las medias y los rangos describen tres muestras por combinacion. El orden de perfiles fue A, B, C y D, con tres rondas de costes por perfil; no se midieron temperatura ni consumo.

Imagen restituida: PRODUCTO. La confirmacion de la pantalla corresponde a una observación directa.
