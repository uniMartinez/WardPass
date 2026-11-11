# ADR 0014 Indicacion LED del tiempo restante de sesion

Fecha: 2026-10-29. Cambio: FW-2026-10-29-73. Estado: implementado en fuentes.

## Decision

Reutilizar la referencia last_activity_ y el plazo kSessionTimeoutMs del controlador. mark_activity conserva su asignacion del tick actual y comunica exactamente ese tick y pdMS_TO_TICKS(kSessionTimeoutMs) a StatusLed mediante set_session_activity. No se cambia el plazo de 120000 ms, su politica de actividad, el procedimiento de cierre, la autenticacion o los tiempos biometricos.

El LED utiliza el unico esp_timer ya existente, con actualizacion cada 50000 microsegundos. En SessionActive calcula el tiempo transcurrido con resta TickType_t, incluida la vuelta del contador, y determina el verde desde el tiempo restante. No hay un nuevo contador de sesion persistente o un segundo temporizador. Los valores se conservan en RAM y se protegen con el mismo portMUX de estado y color.

## Patrones

Con mas de 30 segundos restantes se mantiene verde continuo. Entre 30 segundos y mas de 10 segundos se produce verde 1800 ms y apagado 200 ms cada dos segundos. Con 10 segundos o menos se produce verde 300 ms y apagado 200 ms cada medio segundo. La fase de esos intervalos procede del tiempo transcurrido desde la ultima actividad registrada; no es un reloj que se reinicie al entrar en cada pantalla.

Nueva actividad registrada reinicia la referencia del aviso visual al mismo tiempo que actualiza la del controlador. Una operacion que cambie temporalmente el color no refresca por si sola el plazo. El LED indica tramos nominales, sin pretender mostrar segundos exactos. El temporizador de 50 ms y el planificador condicionan la actualizacion fisica; no se afirma precision medida.

Al alcanzar el plazo, la componente verde queda apagada fuera de los pulsos de respaldo hasta que el controlador cambie efectivamente el estado. El callback LED no desactiva sesiones, no limpia claves, no publica eventos y no sustituye a next_event o lock_session. El rojo de sesion bloqueada aparece al cambiar el controlador a Locked. No se representa un bloqueo antes de que el controlador lo ordene.

## Convivencia con respaldo pendiente

Los dos pulsos amarillos de 200 ms cada cinco segundos mantienen su reloj independiente. set_session_activity no reinicia pattern_start_us_. Durante un pulso de respaldo se encienden rojo y verde juntos, incluso si el aviso de inactividad esta en su intervalo apagado. Fuera de esos pulsos, el verde sigue el tiempo restante. Esto se compone en una unica decision RGB, sin desactivar solo verde y dejar rojo accidentalmente.

Off conserva apagado; Locked y Error conservan rojo; Authenticating conserva azul, tambien utilizado por el producto durante la sincronizacion microSD. Esos estados tienen prioridad completa y no muestran cuenta atras o amarillo. Al volver a SessionActive se calcula el plazo desde la referencia de actividad conservada, no desde el cambio de color.

Para consumidores antiguos que no proporcionen una referencia de sesion, el timeout interno del LED comienza en cero y conserva el comportamiento verde y amarillo anterior. set_session_activity con timeout cero desactiva expresamente solo la superposicion de cuenta atras. El producto normal siempre pasa su plazo existente de 120 segundos.
