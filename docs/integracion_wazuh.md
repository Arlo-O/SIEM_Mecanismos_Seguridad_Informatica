# Integración segura con Wazuh (Paso 7)

Documento de **diseño**. Antes de implementar los conectores hay que contrastar cada punto con la documentación de la versión instalada (`wazuh-states-vulnerabilities-*` e interfaz de vulnerabilidades dependen de la versión; la guía de la comunidad indica que el endpoint `/vulnerability` del servidor se retiró a partir de 4.8).

## 1. Qué interfaz se usa para cada fuente

| Fuente | Interfaz | Puerto | Recurso | Motivo |
|---|---|---|---|---|
| Alertas | API del indexador | 9200 | `wazuh-alerts-*` (`_search`, filtro por `timestamp`, orden ascendente, paginación `search_after`) | Las alertas se almacenan como índices en el indexador |
| Vulnerabilidades | API del indexador | 9200 | `wazuh-states-vulnerabilities-*` (campos `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`, `package.name`, `package.version`, `agent.id`, `agent.name`) | Índice de estado de Vulnerability Detection |
| SCA | API del servidor | 55000 | `GET /sca/{agent_id}` y `GET /sca/{agent_id}/checks/{policy_id}` | El resultado de SCA se expone por la API del servidor |
| Agentes / estado | API del servidor | 55000 | `GET /agents` | Mapear `agent.id` → activo y verificar que los agentes estén conectados |

Los endpoints exactos, parámetros y campos **se verifican con una consulta real** antes de fijar el contrato; el resultado queda en `docs/contrato_api.md` (pendiente, se genera en la fase 2).

## 2. Autenticación y permisos

| Aspecto | Diseño |
|---|---|
| API del servidor | Autenticación por usuario/contraseña para obtener un **token JWT** (`/security/user/authenticate`; confirmar el método HTTP admitido por la versión instalada); el token se envía en la cabecera `Authorization: Bearer …` |
| Renovación | Se guarda la hora de emisión; ante `401` se reautentica **una vez** y se repite la consulta; si vuelve a fallar se registra el error y se salta esa fuente en la ejecución |
| API del indexador | Usuario propio con rol de **solo lectura** limitado a los patrones `wazuh-alerts-*` y `wazuh-states-vulnerabilities-*` |
| Cuenta de servicio del servidor | Rol de lectura sobre `agents:read` y `sca:read` (verificar los nombres exactos de acciones en la versión instalada) |
| Principio | Ninguna operación de escritura, reinicio ni *active response* desde el agente (RNF-05) |

## 3. Credenciales y secretos

- Variables de entorno cargadas desde `.env` (fuera del repositorio; ver `.env.example` y `.gitignore`).
- Nunca en código, configuración versionada, registros ni mensajes de error.
- Credenciales distintas por interfaz y distintas de las del administrador.
- Rotación manual al terminar el laboratorio.

## 4. TLS

- Verificación de certificado **activada** (`verify=<ruta CA>`); prohibido `verify=False` salvo en una prueba local documentada.
- La CA del laboratorio se distribuye al equipo donde corre el agente (`WAZUH_CA_BUNDLE`).
- Si la verificación falla, la ejecución de esa fuente se aborta y se registra el motivo.

## 5. Acceso de red

El agente corre en un equipo del laboratorio. Las reglas de firewall permiten 55000 y 9200 **solo** desde ese equipo hacia el gestor/indexador.

## 6. Manejo de fallos

| Situación | Comportamiento | Registro |
|---|---|---|
| Error de conexión / *timeout* | Reintentos con espera exponencial (máx. 3); si persiste, la fuente se marca fallida en `runs` y las demás continúan | `errors` en `runs` |
| Token vencido (`401`) | Reautenticar una vez y reintentar | Evento de renovación (sin el token) |
| Respuesta vacía | Se considera ejecución válida con 0 registros; el cursor no avanza más allá de `interval_to` | `records_fetched = 0` |
| Campo ausente o tipo inválido | Se rechaza **ese registro**, no el lote | `records_rejected` + motivo + `raw_ref` |
| Respuesta malformada / esquema distinto | Se guarda la muestra mínima necesaria para depurar (sin secretos) y se aborta la fuente | `errors` |
| Duplicado | Se descarta por `finding_id` | contador de duplicados |

## 7. Qué se registra y qué no

Se registra: fuente, intervalo consultado, estado, número de registros, identificadores procesados, parámetros de priorización, versión de configuración.
No se registra: contraseñas, tokens, cabeceras `Authorization`, `full_log` completo salvo cuando la evidencia sea imprescindible y sin datos personales.

## 8. Modo de consulta

*Polling* con intervalo configurable (por defecto 5 min). Cursor por `timestamp` más desempate por `_id`; el intervalo se solapa levemente (p. ej. 30 s) y la deduplicación evita reprocesar. El intervalo se documenta para poder discutir su efecto en la latencia de triage.

## 9. Pruebas de conectividad (fase 1–2)

1. Autenticación correcta y con credenciales erróneas.
2. Consulta de un agente conocido; consulta de un agente inexistente.
3. Consulta con rango vacío.
4. Verificación de que el usuario de servicio **no** puede escribir (debe recibir `403`).
5. Verificación TLS con CA correcta e incorrecta.
