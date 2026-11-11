# Editor local de texto por carruseles

## Contrato de interacción

| Vista | Giro | 1X | 2X | HOLD |
|---|---|---|---|---|
| Selección de carácter | carácter anterior o siguiente | inserta el carácter visible | abre `ACCIONES` | borra el último carácter |
| `ACCIONES` | acción anterior o siguiente | ejecuta la acción entre corchetes | vuelve al editor sin ejecutar | sin acción |

El debounce permanece en 35 ms, HOLD usa 700 ms y la espera para distinguir 1X
de 2X usa 300 ms. El clic simple se publica al terminar esta última espera.

## Vista de caracteres

```text
USUARIO
Danie
abc i [j] k
1X-OK 2X-MENU H-DEL
```

La fila 1 muestra los últimos 18 caracteres del valor. Cuando el campo es
secreto, se sustituye cada carácter por `*`. La fila 2 muestra modo, carácter
anterior, carácter actual entre corchetes y carácter siguiente. Un espacio se
representa como `SP` en el carrusel y se inserta como un espacio real.

Las etiquetas minúsculas, los caracteres del modo `abc` y los símbolos usan
glifos de 5 x 7. Las mayúsculas y los dígitos usan 5 x 6. Todos mantienen un
avance horizontal de 6 píxeles. En las opciones, el texto inicia en el borde
superior de la franja para que los glifos de siete filas sean visibles completos.

Los modos son:

| Modo | Conjunto |
|---|---|
| `abc` | `a` a `z` |
| `ABC` | `A` a `Z` |
| `123` | `0` a `9` |
| `SYM` | espacio y `!#$%&()*+-./:=?@_` |

## Vista de acciones

La primera fila del cuerpo queda vacía y la segunda centra tres posiciones del
carrusel:

```text
ACCIONES

CAN [abc/ABC] 123
1X-OK 2X-VOLVER
```

Las posiciones de un campo de texto son:

```text
CAN [abc/ABC] 123
abc/ABC [123] SYM
123 [SYM] FIN
SYM [FIN] CAN
FIN [CAN] abc/ABC
```

Un campo numérico usa tres posiciones:

```text
CAN [123] FIN
123 [FIN] CAN
FIN [CAN] 123
```

## Semántica de salida

- `FIN`: acepta si la longitud alcanza el mínimo; en otro caso muestra
  `MINIMO N` y conserva la vista de acciones.
- `CAN`: borra el borrador, restaura el texto original y devuelve cancelación.
- `2X-VOLVER`: solo cierra el menú de acciones y conserva el borrador.
- cierre de sesión o timeout: restaura el original y devuelve cancelación.

La copia original admite como máximo 160 bytes, que corresponde al mayor campo
actual del registro de cuenta. Se borra mediante `secure_zero()` al aceptar o
cancelar.

## Separación de responsabilidades

```text
EncoderInput -> Event: Select / DoubleSelect / LongSelect
       |
       v
TextEditorState -> vista, modo e índices
       |
       v
ProductController -> transacción y cadenas del cuadro
       |
       v
UiFrame -> Renderer -> SSD1306
```

`TextEditorState` no recibe coordenadas ni escribe el framebuffer. El renderer
no interpreta gestos ni decide acciones.
