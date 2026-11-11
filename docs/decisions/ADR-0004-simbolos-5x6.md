# ADR-0004: símbolos en celda de 5 x 6 píxeles

- Estado: aceptada
- Fecha: 2026-08-30
- Cambio: `UI-2026-08-30-03`

La altura 5 x 6 de esta decisión fue reemplazada posteriormente por
`ADR-0005-reticula-fuente-5x7.md`. El alcance y el catálogo permanecen como
antecedente del rediseño.

## Contexto

La observación directa del OLED físico indicó que los símbolos necesitaban el
mismo ajuste que las minúsculas de 5 x 6. El catálogo anterior
declaraba cinco filas visibles y recibía una sexta fila vacía por
inicialización del arreglo compartido.

## Decisión

Los 17 símbolos insertables del modo `SYM` y los cuatro signos auxiliares
`<`, `>`, `[` y `]` se rediseñan explícitamente dentro de una celda de 5 x 6.
El espacio conserva seis filas vacías. El glifo de sustitución `?` usa también
el patrón de seis filas.

La celda de seis filas no obliga a encender píxeles en todas ellas. Signos como
`:`, `-` y `=` conservan filas vacías para mantener su posición y significado.
El ancho permanece en 5 píxeles y el avance horizontal en 6. No cambian la
retícula, las alineaciones, el framebuffer ni el conjunto admitido por el
editor.

Mayúsculas y dígitos conservan cinco valores explícitos y una sexta fila vacía.

## Alternativas consideradas

### Mantener símbolos de 5 x 5

No requiere cambios, pero conserva el catálogo señalado durante la inspección
del OLED.

### Aumentar también el ancho

Permitiría más detalle, pero reduciría la capacidad horizontal y alteraría el
carrusel, las alineaciones y las pruebas de recorte.

### Escalar automáticamente los patrones

Evita el rediseño manual, pero duplica filas sin considerar la anatomía de cada
signo y puede producir símbolos ambiguos.

## Consecuencias

- Los 21 signos no vacíos tienen patrones distintos.
- `_` usa la sexta fila; `-` permanece centrado verticalmente.
- El modo `SYM` conserva el mismo orden y número de opciones.
- Unity comprueba símbolos no vacíos, ausencia de duplicados y uso de la sexta
  fila.
- La comprobación automatizada no sustituye la observación directa del OLED.
