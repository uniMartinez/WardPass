# ADR-0006: footer en Y=26 con alfabeto restringido

- Estado: aceptada
- Fecha: 2026-08-30
- Cambio: `UI-2026-08-30-06`

## Contexto

La inspección física mostró que iniciar el texto del footer en `Y=25` elimina
la fila negra superior. Los píxeles blancos de las letras pueden confundirse
con el fondo blanco de la segunda opción y reducen la legibilidad.

## Decisión

- El área del footer permanece en `Y=25..31`.
- El texto comienza en `Y=26`; `Y=25` queda negro como separación visual.
- Las letras del footer se normalizan a `A-Z`.
- Se permiten dígitos 5 x 6 y espacios para contadores y tiempos.
- Se permite `-` como única excepción de signo porque su trazo permanece en la
  fila central y no puede recortarse en los bordes verticales del footer.
- Los demás signos se reemplazan por espacios antes del renderizado.
- Los textos conocidos evitan signos: `1 DE 7`, `MUESTRA 1 DE 2`,
  `1X-OK 2X-MENU H-DEL` y porcentajes expresados con `PCT`.
- Las barras de progreso conservan su geometría.

## Consecuencias

- El footer dispone de seis filas visibles, suficientes para mayúsculas y
  dígitos 5 x 6.
- Minúsculas y símbolos 5 x 7 continúan disponibles en las opciones, pero no
  se renderizan en el footer.
- Las entradas dinámicas del footer se normalizan sin modificar el texto
  original proporcionado por el llamador.
- El contraste, la separación negra y los atajos con `-` fueron comprobados
  mediante observación directa del OLED.

## Decisión reemplazada

Esta ADR reemplaza únicamente el ajuste del footer a `Y=25` descrito en
ADR-0005 y en `UI-2026-08-30-05`. Las coordenadas del header y de las opciones,
así como el catálogo 5 x 6/5 x 7, permanecen vigentes.
