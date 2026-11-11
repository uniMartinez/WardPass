# ADR-0002: editar texto mediante carruseles y gestos diferenciados

- Estado: aceptada
- Fecha: 2026-08-30
- Cambio: `UI-2026-08-30-01`

## Contexto

La prueba física del teclado anterior mostró que recorrer una lista única de
letras, números, símbolos, borrado y finalización no resultaba cómodo. Además,
la pulsación larga terminaba la edición, por lo que el usuario no disponía de
un gesto directo para borrar ni de una cancelación transaccional.

El OLED conserva la retícula de cabecera, dos filas y pie. La solución debe
seguir componiéndose mediante `UiFrame`, sin bitmaps completos por carácter o
por posición del menú.

## Decisión

Se separan dos estados de interacción:

- `CharacterSelection`: giro para recorrer el modo actual, 1X para insertar,
  2X para abrir acciones y HOLD de 700 ms para borrar;
- `ActionMenu`: giro para recorrer el carrusel, 1X para ejecutar y 2X para
  volver al editor sin ejecutar la opción.

El carrusel de texto contiene `abc/ABC`, `123`, `SYM`, `FIN` y `CAN`. Los campos
numéricos exponen `123`, `FIN` y `CAN`. `FIN` confirma el búfer editado; `CAN`
restaura la copia original y devuelve cancelación al consumidor.

El componente `editor` conserva únicamente modo, vista e índices. No posee el
búfer ni conoce el framebuffer. `ProductController` conserva la copia temporal,
aplica inserción y borrado, y produce un `UiFrame` efímero.

El encoder clasifica los gestos con `ButtonGesture`. El primer clic corto queda
pendiente durante 300 ms mediante un temporizador FreeRTOS. Un segundo clic
dentro de esa ventana publica `DoubleSelect`; al vencer se publica `Select`.

La fuente 5 x 5 incorpora minúsculas y los signos utilizados por los
carruseles. El carácter seleccionado permanece visible también en campos cuyo
valor está enmascarado, según la decisión actual de interfaz.

## Alternativas consideradas

### Selección lineal anterior

No requiere un evento adicional, pero mezcla caracteres y acciones en un
recorrido largo y mantiene el borrado como una opción distante.

### Confirmar el primer clic inmediatamente

Reduce la latencia, pero el primer clic de un doble clic insertaría un carácter.
Deshacer esa inserción acoplaría la clasificación física con la transacción de
texto y produciría un cambio visible intermedio.

### Guardar una pantalla por posición

Reproduce composiciones fijas, pero multiplica recursos para contenido que ya
puede expresar el renderer dinámico.

## Consecuencias

- El clic simple se publica después de la ventana de 300 ms.
- HOLD ya no finaliza el editor y solo borra en `CharacterSelection`.
- `FIN` y `CAN` tienen resultados distintos y explícitos.
- Una cancelación o cierre de sesión restaura el contenido original.
- Mostrar el carácter seleccionado facilita la entrada, pero conserva un riesgo
  de observación física en campos secretos.
- La compilación no valida la comodidad del intervalo ni el rebote real; ambos
  requieren una prueba con el encoder físico.
