# ADR-0003: minúsculas de 5 x 6 píxeles

- Estado: aceptada
- Fecha: 2026-08-30
- Cambio: `UI-2026-08-30-02`

La afirmación de esta decisión sobre símbolos de cinco filas fue reemplazada
por `ADR-0004-simbolos-5x6.md`. La altura de las minúsculas fue reemplazada
posteriormente por `ADR-0005-reticula-fuente-5x7.md`.

## Contexto

La primera inspección del editor por carruseles en el OLED físico confirmó su
flujo de entrada y el menú de acciones, pero las minúsculas de 5 x 5 resultaron
difíciles de distinguir. La retícula reserva 7 píxeles para cada fila y el
texto comienza un píxel después de su borde superior.

## Decisión

Se conserva un ancho de 5 píxeles y un avance horizontal de 6 píxeles. Los 26
glifos minúsculos pasan a una matriz de 5 x 6 y usan la sexta fila disponible.
Mayúsculas, dígitos y símbolos conservan sus cinco filas visibles; su sexta fila
queda vacía mediante la inicialización del arreglo compartido.

El texto sigue comenzando en `y + 1`. Por tanto, una minúscula puede ocupar los
seis píxeles restantes de una franja de 7 sin invadir los separadores. No se
modifican el ancho del texto, las alineaciones, el framebuffer ni las
dimensiones de las pantallas.

Las funciones internas dejan de incluir `5x5` en el nombre porque el catálogo
contiene ahora dos alturas visibles.

## Alternativas consideradas

### Mantener 5 x 5

No cambia el renderer, pero conserva el problema de legibilidad observado en el
OLED real.

### Usar 5 x 7

Proporciona otra fila, pero no cabe con el desplazamiento superior actual sin
ocupar el separador o cambiar la retícula.

### Mostrar únicamente mayúsculas

Es más legible con la fuente existente, pero oculta la diferencia entre los
modos `abc` y `ABC` del editor.

## Consecuencias

- La capacidad horizontal permanece sin cambios.
- Las minúsculas ya no conservan margen inferior dentro de las filas de 7 px.
- El nuevo raster se comprueba mediante un caso Unity que observa la sexta fila.
- La compilación no demuestra legibilidad; el resultado debe inspeccionarse en
  el mismo OLED físico.
