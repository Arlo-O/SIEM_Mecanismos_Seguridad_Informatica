# Decisiones de diseño y alcance (Paso 1)

Proyecto: *Detección y priorización de alertas SIEM mediante agente de IA* — Mecanismos de Seguridad Informática.
Autor: Arlo Nicolás Ocampo Gallego. Estado: **diseño congelado para la entrega del 2026-10-25**.

> Estado real del proyecto: solo existen el anteproyecto y el artículo IEEE (segunda entrega). Wazuh **no** está desplegado, el agente **no** está implementado y ningún modelo ha sido evaluado. Todo lo que sigue es diseño.

## 1. Decisiones congeladas

| ID | Decisión | Valor | Justificación breve |
|---|---|---|---|
| D-01 | Plataforma SIEM | Wazuh (código abierto), versión 4.x ≥ 4.8 (fijar la versión exacta al instalar) | Aprobada en el anteproyecto. Desde 4.8 las vulnerabilidades se consultan en el indexador, no en el endpoint `/vulnerability` del servidor. |
| D-02 | Entorno | LAN virtualizada y aislada: 1 servidor, 1–2 estaciones de trabajo, 1 firewall; tráfico controlado | OE1. Evita probar ataques fuera de infraestructura autorizada. |
| D-03 | Fuentes | Alertas (`wazuh-alerts-*`), Vulnerability Detection (`wazuh-states-vulnerabilities-*`), SCA (API del servidor) e inventario de activos (`assets.csv`) | Cubren las seis categorías de la taxonomía. |
| D-04 | Núcleo funcional | Ingesta → normalización → contexto → scoring → clasificación → recomendación → reporte | Es lo que prometen OE2 y OE3. |
| D-05 | Modelo principal | Scoring ponderado interpretable (5 factores, renormalización por factores aplicables/disponibles) | Auditable y defendible (RNF-02). |
| D-06 | Modelo comparativo | Random Forest **exploratorio**: solo se reporta como resultado si hay etiquetas independientes y suficientes | El anteproyecto lo declara opcional. Evita circularidad (etiquetas generadas por el propio scoring). |
| D-07 | Modo de operación | Consulta periódica (*polling*) con intervalo configurable y cursor por `timestamp` | Más simple y reproducible que integraciones en tiempo real. |
| D-08 | Respuesta | Solo recomendaciones con validación humana; **sin remediación automática** | RNF-05. |
| D-09 | Persistencia | SQLite local (hallazgos, evaluaciones, revisiones, ejecuciones) + archivos de configuración | Trazabilidad con mínimo mantenimiento. |
| D-10 | Salidas | Lista de hallazgos priorizados (JSON/CSV) y reporte periódico por activo (Markdown/HTML → PDF) | Entregables de OE2. |
| D-11 | Escala interna | $S\in[0,1]$; se reporta también $R=100S$ | Reconcilia el artículo (0–1) con el anteproyecto (0–100). |
| D-12 | Lenguaje | Python 3.11+ | Ecosistema de análisis de datos y clientes HTTP. |

## 2. Reconciliación anteproyecto ↔ artículo

| Aspecto | Anteproyecto | Artículo | Decisión adoptada |
|---|---|---|---|
| Título | "Detección inteligente de anomalías…" | "Detección y priorización de alertas SIEM…" | Mantener el título del artículo: el agente **prioriza**, la detección sigue siendo de Wazuh. Justificarlo en una frase en la introducción. |
| Escala | 0–100 | 0–1 | $S\in[0,1]$, $R=100S$. |
| Bandas de severidad Wazuh (Baja/Media/Alta/Crítica) | Presentadas como nivel base | No aparecen | Solo para **visualización** en reportes. El scoring usa `rule.level/15` continuo. |
| Random Forest | "si el tiempo lo permite" | Modelo comparativo | Extensión exploratoria (D-06). |
| Reporte de vulnerabilidades | Sección "(Opcional)" pero está en OE2 y entregables | Incluido en el flujo | **Obligatorio** (prioridad alta). |
| CICIDS2017 | No figura | Contraste externo | No se equipara a datos de Wazuh. Uso opcional y solo para la extensión supervisada de tráfico. |
| Factores | Severidad, criticidad, exposición, frecuencia, explotabilidad | Mismos cinco | Sin cambios; se añade aplicabilidad por tipo de hallazgo. |
| Niveles de acción | 4 | 4 | Sin cambios. |

## 3. Dentro / fuera del alcance

**Dentro (MVP):** conectores de lectura, normalizador, inventario CSV, extractor de factores, `ScoringEngine`, catálogo de recomendaciones, reporte por activo, registro de revisión del analista, módulo de evaluación con métricas.

**Fuera (no se construirá):** LLM generativo, ejecución automática de respuestas, panel web propio, arquitectura distribuida, ingesta en streaming, ajuste automático de pesos.

**Condicionado:** Random Forest; análisis de sensibilidad de pesos (si hay tiempo y datos suficientes).

## 4. Cuestiones técnicas resueltas por diseño

1. **Acceso a datos:** alertas y vulnerabilidades por la API del indexador (puerto 9200); SCA y agentes por la API del servidor (puerto 55000, JWT). Verificar contra la versión instalada antes de fijar endpoints.
2. **Formulación del Random Forest:** $\hat y_i=\operatorname{RandomForest}(x_i)$. Se elimina la forma $f(Wx+b)$ con softmax y el término de error $\varepsilon$ del scoring.
3. **Independencia de etiquetas:** etiquetas por pauta escrita *antes* de ejecutar el scoring, con doble revisión documentada.
4. **Métricas de tiempo:** se separan MTTD (detección del SIEM, no modificada por el agente) y tiempo de triage (comprensión y priorización).

## 5. Riesgos del proyecto

| Riesgo | Mitigación |
|---|---|
| El laboratorio no llega a tener las seis fuentes | Reportar qué categorías se cubrieron; no afirmar cobertura que no existe |
| Pocas alertas etiquetadas | Random Forest queda exploratorio |
| Cambios de esquema entre versiones de Wazuh | Fijar versión; pruebas de contrato con muestras reales |
| Exploit público difícil de verificar | Estado `unknown` ≠ `none_found`; se excluye el factor y se marca |
| Tiempo | Priorizar: scoring + reporte + escenarios sobre extras |
