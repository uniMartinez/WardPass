# Animaciones de la interfaz

## Modelo temporal

`AnimationState::advance()` recibe la marca actual en milisegundos, el intervalo,
el número de fases y un progreso objetivo. Solo cambia el estado cuando vence el
intervalo. No espera ni bloquea la tarea.

```text
tiempo actual -> advance() -> fase y progreso mostrado -> UiFrame -> render
```

El llamador decide cuándo volver a renderizar. La función devuelve `true` solo
si cambió una fase o el progreso visible.

## Animaciones disponibles

| Recurso | Parámetro | Comportamiento |
|---|---|---|
| Huella | `animation_phase` | Agrega trazos por fase para simular captura. |
| Spinner | `animation_phase` | Cambia el segmento activo alrededor del centro. |
| Progreso | `progress` | Ajusta el relleno entre 0 y 100. |
| Progreso suavizado | `displayed_progress` | Avanza o retrocede un punto por intervalo hacia el objetivo. |
| Cuenta regresiva | `footer_text` | El consumidor calcula y entrega el tiempo restante. |

## Reglas

- Usar marcas de tiempo monotónicas.
- No llamar `delay()` ni esperar dentro del renderer.
- Mantener la fase visual fuera de la máquina de estados funcional.
- Limitar la frecuencia de dibujo para no ocupar la tarea con cuadros idénticos.
- Borrar o sustituir el cuadro al abandonar una vista con información sensible.
- Probar el retorno de `advance()` en los límites del intervalo y al envolver la
  fase.

## Extensiones futuras

Las transiciones entre menús pueden implementarse desplazando coordenadas de
componentes durante un número reducido de fases. Esa extensión requiere que
cabecera, filas y pie acepten un desplazamiento, además de pruebas de recorte.
No está implementada en este cambio.

