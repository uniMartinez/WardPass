# Renderer dinámico del OLED

## Flujo de datos

```text
Estado del producto
       |
       v
UiFrame efímero
       |
       v
Renderer -> componentes -> fuente, iconos y primitivas
       |
       v
Framebuffer de 512 bytes
       |
       v
esp_lcd_panel_draw_bitmap() -> SSD1306 128 x 32
```

La máquina de estados decide el contenido y la acción. El renderer solo decide
cómo convertir ese contenido en píxeles.

## Contrato `UiFrame`

| Campo | Uso | Valores o límite |
|---|---|---|
| `header` | Título de la pantalla | Texto ASCII dibujable por la fuente bitmap de ancho 5 |
| `line1`, `line2` | Contenido o dos opciones | Punteros válidos durante `render_frame()` |
| `footer_text` | Estado, contador o etiqueta | Texto ASCII |
| `selected_line` | Fila seleccionada | `-1`, `0` o `1` |
| `footer_mode` | Composición del pie | ninguno, texto, progreso, progreso con texto o cuenta regresiva |
| `header_icon` | Símbolo a la derecha de la cabecera | icono compartido o ninguno |
| `left_icon` | Símbolo a la izquierda del cuerpo | icono compartido o ninguno |
| `body_alignment` | Alineación de ambas filas | izquierda, centro o derecha |
| `progress` | Valor de la barra | se limita a 0..100 |
| `animation_phase` | Fase visual | interpretada por cada icono animado |

`UiFrame` no copia ni conserva los textos. `Display::render_frame()` lo consume
de forma síncrona. El llamador debe mantener válidos los punteros mientras dura
la llamada.

## Framebuffer

- Dimensiones: 128 x 32 píxeles.
- Profundidad: un bit por píxel.
- Tamaño: 512 bytes.
- Orden: cuatro páginas verticales de 8 píxeles y 128 bytes por página.
- Índice de un píxel: `(y / 8) * 128 + x`.
- Bit de un píxel: `1 << (y % 8)`.

`Canvas` recorta las coordenadas fuera del área. Esto permite que texto, líneas
e iconos se dibujen sin escribir fuera del arreglo.

## Responsabilidades por archivo

| Archivo | Responsabilidad |
|---|---|
| `ui_primitives.cpp` | Píxel, lectura, líneas, rectángulos, relleno y limpieza. |
| `ui_font.cpp` | Catálogo y dibujo de texto; minúsculas 5 x 6 y demás glifos con 5 filas visibles. |
| `ui_icons.cpp` | Iconos pequeños y sus fases. |
| `ui_components.cpp` | Cabecera, filas, selección y tipos de pie. |
| `ui_renderer.cpp` | Composición final de un `UiFrame`. |
| `ui_animation.cpp` | Avance temporal no bloqueante de fase y progreso mostrado. |
| `components/editor` | Estado de carruseles sin coordenadas ni framebuffer. |
| `ssd1306_display.cpp` | Inicialización del panel y envío del framebuffer. |
| `log_display.cpp` | Adaptador de diagnóstico sin contenido sensible. |

## Compatibilidad

Los métodos anteriores de `Display` se mantienen como adaptadores. Esto permite
que los consumidores existentes sigan llamando `render_lines()` u otras
operaciones mientras se migran gradualmente a modelos `UiFrame` explícitos.

## Recursos estáticos

La interfaz no conserva capturas ni pantallas completas generadas. Fuentes,
iconos y primitivas se mantienen como código dentro del componente `ui`.
