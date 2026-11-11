# Componente UI

Este componente renderiza la interfaz monocromática del SSD1306 de 128 x 32 en
tiempo de ejecución. Su contrato público se encuentra en `include/vault/ui`.

## Uso básico

```cpp
vault::ui::UiFrame frame{};
frame.header = "MENU";
frame.line1 = "CUENTAS";
frame.line2 = "ANADIR";
frame.footer_text = "1 DE 7";
frame.selected_line = 0;
frame.body_alignment = vault::ui::TextAlign::Left;
display.render_frame(frame);
```

Los punteros de texto deben permanecer válidos durante `render_frame()`. La
llamada es síncrona y no conserva el `UiFrame`.

El texto del footer se dibuja desde `Y=26`. Antes de dibujarlo, las minúsculas
se convierten a mayúsculas y solo se conservan `A-Z`, dígitos, espacios y `-`.
Los demás signos se sustituyen por espacios. Esta regla no afecta header ni
opciones.

## Estructura

- `ui_primitives.cpp`: dibujo elemental y empaquetado SSD1306.
- `ui_font.cpp`: fuente bitmap de ancho 5, con mayúsculas y dígitos de 6 filas,
  y minúsculas y símbolos de 7.
- `ui_icons.cpp`: símbolos compartidos y fases.
- `ui_components.cpp`: retícula y componentes visuales.
- `ui_renderer.cpp`: composición completa.
- `ui_animation.cpp`: estado de animación por tiempo.
- `ssd1306_display.cpp`: transporte al panel.
- `log_display.cpp`: implementación de diagnóstico filtrada.

## Orientacion fisica

`Ssd1306Display::initialize()` aplica `esp_lcd_panel_mirror(panel, true, true)`
despues de inicializar el SSD1306 y antes de encenderlo. Invierte ambos ejes
respecto a la orientacion inicial del controlador, equivalente a un giro de
180 grados, para el montaje previsto del producto.
Si falla el envio de los comandos de orientacion, initialize devuelve ese error.
El framebuffer, las coordenadas del renderer y el pinout no cambian.

## Seguridad

- No pase secretos a `LogDisplay`.
- Llame `Renderer::clear_sensitive()` o reemplace el cuadro cuando una vista
  sensible deje de estar visible.
- No almacene punteros a buffers temporales después de `render_frame()`.

## Especificación visual

Los archivos visuales editables y las referencias de pantalla se conservan en
el directorio `ui/` de WardPass, fuera del firmware. El código de este
componente contiene la implementación usada por el producto. La fuente
distingue mayúsculas de minúsculas; estas últimas usan 5 x 7. Los símbolos del
editor y los signos auxiliares también tienen patrones explícitos de 5 x 7.
Mayúsculas y dígitos usan 5 x 6.
