# Requisitos y trazabilidad (Paso 2)

## 1. Requisitos funcionales

| ID | Requisito | Criterio verificable | Módulo | Prueba |
|---|---|---|---|---|
| RF-01 | Obtener información de Wazuh | El conector consulta las fuentes autorizadas y registra resultado o error (fuente, intervalo, estado, nº de registros) | `WazuhServerClient`, `WazuhIndexerClient` | T-05, T-09 |
| RF-02 | Normalizar los eventos | Los datos válidos se convierten al esquema `Finding` conservando referencia al registro original; los duplicados se detectan por `finding_id` | `Normalizer` | T-01, T-02, T-03, T-10 |
| RF-03 | Clasificar por categoría | Cada hallazgo válido recibe una de las seis categorías o queda como `no_clasificado` | `Normalizer` (reglas de mapeo, `taxonomia.md`) | T-11 |
| RF-04 | Incorporar contexto del activo | El hallazgo se asocia con su activo y su criticidad/exposición; si no existe, se marca `activo_desconocido` | `AssetInventory` | T-04 |
| RF-05 | Calcular prioridad contextual | Puntaje $S$ reproducible con los factores, pesos y umbrales documentados | `FeatureExtractor`, `ScoringEngine` | T-01, T-02, T-06, T-07 |
| RF-06 | Recomendar acciones | Cada hallazgo priorizado tiene una recomendación del catálogo según categoría y prioridad | `RecommendationEngine` | T-12 |
| RF-07 | Generar reportes | Reporte por periodo agrupado por activo, con CVE, CVSS, puntaje, prioridad, evidencia y remediación | `ReportGenerator` | T-03, T-08 |
| RF-08 | Registrar intervención humana | Se guarda decisión (aceptada/rechazada/ajustada), comentario, autor y fecha | `AnalystReview` | T-13 |
| RF-09 | Comparar enfoques | Mismos hallazgos y misma referencia: ordenación nativa (`rule.level`/CVSS) vs. agente | `EvaluationModule` | T-14 |

## 2. Requisitos no funcionales

| ID | Requisito | Verificación |
|---|---|---|
| RNF-01 | Seguridad de credenciales: nada de secretos en el código ni en el repositorio | Revisión de `.gitignore`, `.env.example`, búsqueda de secretos antes de cada *commit* |
| RNF-02 | Trazabilidad: cada prioridad se explica con entradas, pesos y reglas | `Evaluation.factor_values`, `weights_used`, `flags` guardados (T-07) |
| RNF-03 | Robustez: errores de consulta, campos ausentes o malformados se registran sin detener el lote | T-05, T-10 |
| RNF-04 | Reproducibilidad: pesos, umbrales, versiones y parámetros versionados | `config/scoring.yaml` + versión de Wazuh + semilla; T-07 |
| RNF-05 | Seguridad operacional: cuenta de solo lectura; sin acciones sobre los equipos | Revisión de permisos del usuario de servicio (T-09) |

## 3. Trazabilidad con los objetivos aprobados

| Objetivo | Requisitos | Componentes | Evidencia futura |
|---|---|---|---|
| **OE1**: LAN + Wazuh con ≥ 3 fuentes, Vulnerability Detector, SCA y taxonomía | RF-01 (precondición), RF-03 | Laboratorio, agentes Wazuh, `assets.csv`, `taxonomia.md` | Configuración, evidencias de agentes conectados, alertas recibidas por fuente, resultados de Vulnerability Detection y SCA |
| **OE2**: agente que clasifica y genera recomendaciones y reportes | RF-01…RF-08, RNF-01…RNF-05 | Clientes, `Normalizer`, `AssetInventory`, `FeatureExtractor`, `ScoringEngine`, `RecommendationEngine`, `ReportGenerator`, `AnalystReview` | Código, pruebas unitarias, registros de ejecución, reportes generados |
| **OE3**: evaluación frente al SIEM sin agente | RF-09, RNF-04 | `EvaluationModule`, banco de pruebas | Conjunto de prueba, etiquetas, métricas, matrices de confusión, comparación |

## 4. Preguntas de investigación ↔ métricas

| Pregunta | Objetivo | Métrica |
|---|---|---|
| PI-1: ¿Una prioridad contextual ordena mejor los hallazgos que la severidad nativa? | OE3 | Precisión/recall/F1 por clase frente a la etiqueta de referencia; correlación de rangos (Spearman) con el orden de referencia |
| PI-2: ¿Los hallazgos críticos quedan en las clases más altas? | OE3 | Cobertura de vulnerabilidades críticas en "Atender pronto" + "Atender inmediatamente" |
| PI-3: ¿Se reduce el tiempo que toma comprender y priorizar un hallazgo? | OE3 | Tiempo de triage (medido por separado del MTTD) |
| PI-4: ¿Qué tan estable es la priorización ante cambios de pesos? | OE3 | Variación de clase al perturbar pesos ±20 % (análisis de sensibilidad) |

Nota de alcance: el agente no cambia lo que Wazuh detecta, por lo que **no** se formula ninguna hipótesis sobre aumentar la detección ni reducir falsos positivos *del SIEM*. Lo que se mide es la calidad de la asignación de prioridad y el tiempo de triage.
