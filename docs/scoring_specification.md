# Especificación del motor de priorización (Paso 5)

Versión de parámetros: `0.1-diseno` (`config/scoring.yaml`). **Todos los pesos y escalas son provisionales**; no han sido validados experimentalmente.

## 1. Modelo

Para el hallazgo $i$ y el conjunto $A_i$ de factores **aplicables y disponibles**:

$$S_i=\frac{\sum_{j\in A_i} w_j\,x_{ij}}{\sum_{j\in A_i} w_j},\qquad R_i=100\,S_i$$

con $x_{ij}\in[0,1]$, $w_j\ge 0$ y $\sum_{j=1}^{5} w_j=1$ (pesos globales). Cuando $A_i$ contiene los cinco factores el denominador es 1 y la fórmula se reduce a $S_i=\sum_j w_j x_{ij}$.

## 2. Factores y pesos

| $j$ | Factor | Peso $w_j$ | Justificación |
|---|---|---|---|
| 1 | Severidad base | 0,30 | Es la señal nativa más directa del impacto o la probabilidad |
| 2 | Criticidad del activo | 0,25 | Introduce el contexto del que carece la severidad nativa |
| 3 | Exposición | 0,15 | Alcanzabilidad del activo |
| 4 | Frecuencia | 0,10 | Recurrencia; menos peso porque es sensible a ráfagas benignas |
| 5 | Explotabilidad conocida | 0,20 | Evidencia de explotación práctica (solo vulnerabilidades) |

## 3. Normalización

| Factor | Regla | Dato ausente |
|---|---|---|
| Severidad (alerta) | `rule.level / 15` | `None` |
| Severidad (vulnerabilidad) | `CVSS base / 10` | `None` |
| Severidad (SCA) | Tabla configurable por check; por defecto 0,5 con bandera `severidad_por_defecto` | — |
| Criticidad | `criticality / 5` (inventario) | `None` si activo desconocido |
| Exposición | Escala de `taxonomia.md` (0 / 0,25 / 0,75 / 1) | `None` si activo desconocido |
| Frecuencia | $\min(n/k,1)$; $n$ = eventos comparables (misma `rule.id` y mismo activo) en la ventana de 15 min; $k=10$ | $n$ siempre disponible para alertas |
| Explotabilidad | `known` → 1; `none_found` → 0; `unknown` → `None` | `None` |

**Ausencia de evidencia ≠ ausencia de información:** `none_found` significa que se consultó y no hay exploit público; `unknown` significa que no se pudo comprobar y el factor se excluye (no vale 0).

## 4. Reglas de aplicabilidad y datos ausentes

### 4.1 Factores aplicables por tipo

| Tipo | Severidad | Criticidad | Exposición | Frecuencia | Explotabilidad |
|---|:--:|:--:|:--:|:--:|:--:|
| Alerta (C1–C4) | ✔ | ✔ | ✔ | ✔ | ✘ |
| Vulnerabilidad (C5) | ✔ | ✔ | ✔ | ✘ | ✔ |
| SCA (C6) | ✔ | ✔ | ✔ | ✘ | ✘ |

### 4.2 Datos ausentes

1. Se excluye el factor ausente, se renormaliza con los restantes y se registra en `excluded_factors` y `flags`.
2. **Sin severidad base** → `not_evaluable` (no hay puntaje).
3. **Peso disponible < 0,50** → `insufficient_data`: no se emite prioridad y el hallazgo pasa a revisión manual. Consecuencia: una alerta de un activo desconocido (peso disponible 0,30 + 0,10 = 0,40) siempre requiere revisión manual; no se inventa criticidad.
4. Nunca se imputa 0 a un dato ausente.

### 4.3 Limitación conocida de la renormalización

Excluir un factor equivale a suponer que valdría el promedio ponderado de los demás. Una vulnerabilidad con explotabilidad `unknown` puede puntuar **más alto** que otra idéntica con `none_found` (EJ-3 frente a su variante, abajo). Por eso las banderas siempre acompañan al puntaje y el reporte distingue "puntaje completo" de "puntaje con datos incompletos". La alternativa (imputación conservadora) se evaluará en el análisis de sensibilidad.

## 5. Umbrales

El puntaje se redondea a 6 decimales antes de clasificar. Los límites inferiores son **inclusivos**.

| $S$ | $R$ | Prioridad |
|---|---|---|
| $0\le S<0{,}25$ | $0\le R<25$ | Informativo |
| $0{,}25\le S<0{,}50$ | $25\le R<50$ | Revisar |
| $0{,}50\le S<0{,}75$ | $50\le R<75$ | Atender pronto |
| $0{,}75\le S\le 1$ | $75\le R\le 100$ | Atender inmediatamente |

## 6. Ejemplos calculados manualmente (verificados con `tests/test_scoring_engine.py`)

Los activos son los del `assets.example.csv` (**ejemplo de estructura, no inventario real**): `srv-lab` criticidad 5 → 1,0, exposición Interna → 0,25; `ws-01` criticidad 2 → 0,4.

**EJ-1 — Alerta, activo conocido (T-01).** `rule.level = 10` → 0,6667; criticidad 1,0; exposición 0,25; $n=8$, $k=10$ → 0,8.
Aplicables: 1–4, peso disponible 0,80.
$S=(0{,}30\cdot0{,}6667+0{,}25\cdot1+0{,}15\cdot0{,}25+0{,}10\cdot0{,}8)/0{,}80=0{,}5675/0{,}80=0{,}709375$ → $R=70{,}94$ → **Atender pronto**.

**EJ-2 — Vulnerabilidad con exploit conocido (T-02).** CVSS 9,8 → 0,98; criticidad 1,0; exposición 0,25; explotabilidad 1.
Peso disponible 0,90.
$S=(0{,}294+0{,}25+0{,}0375+0{,}20)/0{,}90=0{,}7815/0{,}90=0{,}868333$ → **Atender inmediatamente**.

**EJ-3 — Vulnerabilidad con explotabilidad desconocida (T-04).** CVSS 7,5 → 0,75; criticidad 0,4; exposición 0,25; explotabilidad `unknown`.
Peso disponible 0,70.
$S=(0{,}225+0{,}10+0{,}0375)/0{,}70=0{,}3625/0{,}70=0{,}517857$ → **Atender pronto**, bandera `exploitability:dato_ausente`.
Variante con `none_found`: $S=0{,}3625/0{,}90=0{,}402778$ → **Revisar** (ilustra la limitación 4.3).

**EJ-4 — Fallo SCA (T-03).** Severidad 0,5 (por defecto); criticidad 0,8; exposición 0,25. Peso disponible 0,70.
$S=(0{,}15+0{,}20+0{,}0375)/0{,}70=0{,}553571$ → **Atender pronto**.

**EJ-5 — Dos alertas distintas (T-07).**
(a) severidad 0,8; criticidad 1,0; exposición 0,75; frecuencia 0,3 → $S=0{,}6325/0{,}80=0{,}790625$ → Atender inmediatamente.
(b) severidad 0,4; criticidad 0,4; exposición 0,25; frecuencia 0,3 → $S=0{,}2875/0{,}80=0{,}359375$ → Revisar.
La diferencia se explica por los factores guardados en `factor_values`.

**EJ-6 — Frontera (T-06).** Todos los factores de una alerta en 0,5 → $S=0{,}5$ exactamente → **Atender pronto**.

## 7. Qué debe registrarse en cada evaluación

`factor_values`, `weights_used` (ya renormalizados), `excluded_factors`, `flags`, `config_version`, `status`. Con eso cualquier puntaje es reproducible sin el agente.

## 8. Extensión supervisada (condicionada)

$\hat y_i=\operatorname{RandomForest}(x_i)$ con $x_i$ = los cinco factores (con indicador de disponibilidad por factor) y clase objetivo en las cuatro prioridades. Condiciones para reportarla como resultado: (i) pauta de etiquetado escrita antes de calcular los puntajes; (ii) etiquetado por el autor y revisión documentada de una muestra por una segunda persona; (iii) división entrenamiento/prueba fijada y estratificada, con semilla registrada; (iv) comparación contra el scoring sobre el **mismo** conjunto de prueba. Si no se cumplen, se presenta como exploratoria.
