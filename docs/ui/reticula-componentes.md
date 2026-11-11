# Retícula y componentes de 128 x 32

## Distribución vertical

| Área | Coordenadas Y | Altura | Contenido |
|---|---:|---:|---|
| Cabecera | 0..7 | 8 px | Título desde `Y=0` y, si se solicita, icono derecho |
| Separador 1 | 8 | 1 px | Línea horizontal |
| Fila 1 | 9..15 | 7 px | Texto desde `Y=9`, selección o icono corporal |
| Separador 2 | 16 | 1 px | Línea horizontal |
| Fila 2 | 17..23 | 7 px | Texto desde `Y=17` o segunda opción |
| Separador 3 | 24 | 1 px | Línea horizontal |
| Pie | 25..31 | 7 px | Fila negra en `Y=25`; texto desde `Y=26` |

No se dibuja barra de desplazamiento lateral. Los menús muestran la opción
actual y la siguiente; la selección se expresa invirtiendo el fondo de la fila
y anteponiendo `>`.

## Fuente

- Ancho de glifo: 5 píxeles.
- Altura visible: 7 píxeles para minúsculas y símbolos; 6 para mayúsculas y
  dígitos.
- Avance horizontal: 6 píxeles.
- Margen recomendado: 2 píxeles.
- En las opciones, minúsculas y símbolos usan `y..y+6`. Mayúsculas y dígitos
  usan `y..y+5` y conservan vacía la séptima fila.
- Alfabeto implementado: mayúsculas y minúsculas ASCII, dígitos y signos usados
  por el firmware y el editor.

Las minúsculas tienen glifos propios de 5 x 7 para diferenciar los modos `abc`
y `ABC`. Los símbolos insertables y auxiliares también se definen en 5 x 7. Un
carácter no definido usa el glifo de interrogación de 5 x 7.

El texto del footer comienza en `Y=26` y ocupa hasta `Y=31`. `Y=25` permanece
negro para separar el texto blanco del fondo blanco de la segunda opción. El
footer admite letras `A-Z`, dígitos, espacios y `-`; las minúsculas se convierten
a mayúsculas y los demás signos se reemplazan por espacios. El guion permanece
centrado verticalmente y no alcanza los bordes de la franja.

## Color

- Fondo de cabecera y pie: negro.
- Texto de cabecera y pie: blanco.
- Cuerpo normal: blanco con texto negro.
- Fila seleccionada: negro con texto blanco.
- Sin grises, tramado, suavizado ni interpolación.

## Componentes

### Cabecera

Centra el título en el ancho disponible. Si hay icono, reserva once píxeles a la
derecha para evitar superposición.

### Filas

Cada fila se limpia o rellena por completo antes de dibujar texto. La alineación
se configura una vez por cuadro. Un icono corporal reserva los primeros
17 píxeles.

### Pie

- `None`: franja vacía.
- `Text`: texto centrado.
- `Countdown`: texto centrado calculado por el consumidor.
- `Progress`: barra de 124 x 5 píxeles.
- `ProgressWithText`: barra de 83 x 5 y etiqueta en el área derecha.

### Iconos

Se conservan solo los símbolos que aportan estado o acción: huella, bloqueo,
advertencia, confirmación, USB y spinner. HID y EEPROM se representan como texto
cuando el contexto ya los identifica.
