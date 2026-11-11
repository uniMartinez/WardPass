# ADR-0001: componer la interfaz en tiempo de ejecución

- Estado: aceptada
- Fecha: 2026-08-29
- Cambio: `UI-2026-08-29-01`

## Contexto

Las veinte composiciones creadas en GIMP muestran estados concretos del
producto. Varias comparten la misma geometría y solo cambian texto, selección,
icono, progreso o cuenta regresiva. Guardar cada combinación como un bitmap de
512 bytes duplica estructura y obliga a exportar y convertir una pantalla nueva
para cada variación.

## Decisión

El firmware compone cada cuadro desde un `UiFrame` efímero mediante:

- un framebuffer de 128 x 32 píxeles, equivalente a 512 bytes;
- primitivas geométricas con recorte;
- una fuente bitmap compartida de 5 x 5;
- componentes fijos de cabecera, filas, selección y pie;
- iconos pequeños dibujados por procedimiento;
- estado de animación separado y actualizado por tiempo.

Los estados del producto suministran datos al renderer. No almacenan ni eligen
bitmaps de pantallas completas para el flujo normal.

## Papel de GIMP

Los XCF y PNG siguen siendo la especificación visual y el material de revisión.
No son la implementación de ejecución de las pantallas normales. Los PNG pueden
convertirse a arreglos para pruebas comparativas, pantallas excepcionales o
regresión visual, siempre que esa decisión se documente por separado.

## Alternativas consideradas

### Bitmap completo por estado

Ventaja: reproducción directa del diseño exportado. Costes: duplicación de 512
bytes por variante, texto rígido y animaciones formadas por múltiples cuadros.

### Plantillas completas preguardadas con texto superpuesto

Ventaja: menos duplicación que un bitmap por estado. Costes: conserva una
dependencia de fondos estáticos y dificulta cambiar la retícula de forma global.

### Componentes procedurales

Ventaja: una sola retícula, contenido dinámico y fases de animación pequeñas.
Coste: la equivalencia visual debe probarse y los glifos e iconos deben mantenerse
como código compartido.

## Consecuencias

- Un cambio de retícula se realiza en un único componente.
- El texto, el progreso y la selección se calculan en tiempo de ejecución.
- Las animaciones no necesitan bitmaps de pantalla completa.
- El renderer debe probar empaquetado, recorte y límites.
- La revisión visual en el OLED real sigue siendo necesaria.

