# ADR-0005: orígenes verticales y fuente de hasta 5 x 7

- Estado: aceptada; ajuste del footer reemplazado por ADR-0006
- Fecha: 2026-08-30
- Cambio: `UI-2026-08-30-04`

## Contexto

La inspección del carrusel `SYM` mostró ambigüedad entre `&`, `@`, paréntesis
y signos angulares. Se decidió aprovechar completamente las filas de opción de
7 píxeles sin aumentar el ancho de los glifos.

## Decisión

La distribución vertical permanece:

| Área | Coordenadas | Inicio del texto |
|---|---:|---:|
| Header | `Y=0..7` | `Y=0` |
| Separador | `Y=8` | no aplica |
| Opción 1 | `Y=9..15` | `Y=9` |
| Separador | `Y=16` | no aplica |
| Opción 2 | `Y=17..23` | `Y=17` |
| Separador | `Y=24` | no aplica |
| Footer | `Y=25..31` | `Y=25` |

El contenedor interno pasa a siete filas. Mayúsculas y dígitos usan seis filas
visibles y una séptima vacía. Minúsculas y símbolos se definen en 5 x 7. El
ancho permanece en 5 píxeles y el avance horizontal en 6.

Los paréntesis usan terminales dobles y segmentos verticales para separarlos de
`<` y `>`. Los patrones de `&` y `@` se reorganizan dentro de las siete filas.
No cambia la etiqueta `SP`, el conjunto `SYM` ni su orden.

## Ajuste del footer

El texto del footer comienza en `Y=25` y dispone de las siete filas visibles,
`Y=25..31`. Esto permite mostrar completas las minúsculas y los símbolos 5 x 7.
La geometría de las barras de progreso conserva su posición anterior.

Este apartado conserva la decisión histórica de `UI-2026-08-30-05`. ADR-0006
la reemplaza: el texto vuelve a `Y=26` y el footer admite letras mayúsculas,
dígitos y espacios.

## Alternativas consideradas

### Aumentar el ancho a seis píxeles

Reduciría la capacidad horizontal y obligaría a cambiar el avance, el recorte y
la composición del carrusel.

### Mantener margen superior en las opciones

Conserva el origen `y + 1`, pero impide mostrar una fuente de siete filas sin
invadir el separador inferior.

### Cambiar la altura de las filas

Requiere retirar separadores o reducir header y footer, alterando la retícula
aprobada.

## Consecuencias

- Las minúsculas y símbolos usan toda la altura disponible en las opciones.
- Mayúsculas y dígitos mantienen una fila libre en la parte inferior.
- Header y footer usan orígenes independientes; el footer aprovecha sus siete
  filas completas.
- Se añaden regresiones para coordenadas, alturas 5 x 6 y altura 5 x 7.
- La validación visual del OLED sigue siendo necesaria.
