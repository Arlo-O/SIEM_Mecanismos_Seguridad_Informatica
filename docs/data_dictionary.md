# Diccionario de datos (Paso 3)

Tres entidades: **Activo**, **Hallazgo** y **Evaluación**. El hallazgo original y la evaluación del agente se guardan por separado.

## 1. Activo (`assets.csv`)

| Campo | Tipo | Oblig. | Descripción |
|---|---|---|---|
| `asset_id` | string | sí | Identificador interno (`A-01`) |
| `wazuh_agent_id` | string | condicional | `agent.id` de Wazuh (clave de unión). Vacío si el equipo solo envía syslog (p. ej. firewall); en ese caso la unión se hace por `hostname` |
| `hostname` | string | sí | Nombre del equipo |
| `ip_address` | string | no | Dirección IP de laboratorio |
| `operating_system` | string | no | Sistema operativo |
| `role` | string | sí | Función del equipo |
| `criticality` | int 1–5 | sí | Ver escala en `taxonomia.md` |
| `criticality_note` | string | sí | Justificación de la criticidad |
| `exposure` | enum | sí | `Aislada`, `Interna`, `Perimetral`, `Publica` |

Reglas de validación: `asset_id` único y `wazuh_agent_id` único cuando existe; `criticality` entera en [1, 5]; `exposure` dentro del enum (sin sinónimos); archivo en UTF-8.

## 2. Hallazgo (`findings`)

| Campo | Tipo | Aplica a | Origen en Wazuh | Observación |
|---|---|---|---|---|
| `finding_id` | string | todos | alertas: `id` de la alerta; vulnerabilidades: hash de (`agent.id`, `vulnerability.id`, `package.name`, `package.version`); SCA: (`agent_id`, `policy_id`, `check id`) | Clave de deduplicación |
| `source` | enum | todos | `alerts`, `vuln_index`, `sca_api` | Procedencia |
| `finding_type` | enum | todos | derivado | `alert`, `vulnerability`, `sca` |
| `category` | enum | todos | derivado (`taxonomia.md`) | C1–C6 o `no_clasificado` |
| `timestamp` | datetime UTC | todos | `timestamp` de la alerta / `@timestamp` o fecha de detección / fecha del escaneo SCA | Se normaliza a UTC |
| `asset_id` | string \| null | todos | unión por `agent.id` | `null` = activo desconocido |
| `native_severity` | float | todos | alertas: `rule.level` (0–15); vulnerabilidades: `vulnerability.score.base` (0–10); SCA: ver nota | Valor original, sin normalizar |
| `native_severity_scale` | enum | todos | derivado | `wazuh_level`, `cvss`, `sca_mapped` |
| `rule_id` | string | alert | `rule.id` | |
| `description` | string | todos | `rule.description` / descripción del CVE / `title` del check | |
| `mitre_technique` | list[string] | alert | `rule.mitre.id` | Vacío si la regla no está mapeada |
| `cve_id` | string | vulnerability | `vulnerability.id` | |
| `cvss_score` | float | vulnerability | `vulnerability.score.base` | |
| `package_name` / `package_version` | string | vulnerability | `package.name`, `package.version` | |
| `policy_id` / `check_id` / `check_result` | string | sca | API SCA | Solo se procesan `failed` |
| `remediation_hint` | string | sca | campo `remediation` del check | Si existe |
| `exploit_status` | enum | vulnerability | verificación externa | `known`, `none_found`, `unknown` |
| `evidence` | json | todos | recorte del registro original | Sin credenciales ni datos personales innecesarios |
| `raw_ref` | string | todos | índice + `_id` / endpoint + parámetros | Trazabilidad al dato original |
| `ingested_at` | datetime UTC | todos | agente | |

Nota SCA: los *checks* SCA de Wazuh no traen una severidad numérica equivalente a CVSS. La severidad base de un check se asigna con una tabla configurable (`config/sca_severity.yaml`, por definir) y se marca `native_severity_scale = sca_mapped`. Hasta verificar los campos que expone la versión instalada, el valor por defecto es 0,5 con bandera `severidad_por_defecto`.

Los campos que no aplican quedan vacíos (`null`) y **no** se interpretan como ausencia de riesgo.

## 3. Evaluación (`evaluations`)

| Campo | Tipo | Descripción |
|---|---|---|
| `finding_id` | string | FK a hallazgo |
| `run_id` | string | Identificador de la ejecución (reproducibilidad) |
| `status` | enum | `scored`, `insufficient_data`, `not_evaluable` |
| `risk_score` | float [0,1] | $S$ |
| `risk_percent` | float [0,100] | $R=100S$ |
| `priority` | enum \| null | Informativo, Revisar, Atender pronto, Atender inmediatamente |
| `factor_values` | json | $x_{ij}$ usados |
| `weights_used` | json | Pesos tras renormalización |
| `excluded_factors` | json | Factor → motivo (`no_aplica`, `dato_ausente`) |
| `flags` | list | `activo_desconocido`, `revision_manual`, `severidad_por_defecto`, … |
| `config_version` | string | Hash de `config/scoring.yaml` |
| `recommendation` | string | Del catálogo |
| `evaluated_at` | datetime UTC | |
| `analyst_status` | enum | `pendiente`, `aceptada`, `rechazada`, `ajustada` |
| `analyst_priority` | enum \| null | Prioridad propuesta por el analista, si difiere |
| `analyst_comment` | string | |
| `reviewed_by` / `reviewed_at` | string / datetime | |

## 4. Tabla de control de ejecuciones (`runs`)

`run_id`, `started_at`, `ended_at`, `source`, `interval_from`, `interval_to`, `records_fetched`, `records_valid`, `records_rejected`, `errors` (lista), `wazuh_version`, `config_version`.
