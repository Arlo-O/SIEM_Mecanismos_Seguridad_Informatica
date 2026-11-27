# Contrato de integración con Wazuh 4.14.11

Estado: inspección inicial validada mediante consultas reales.
Fecha de inspección: 2026-11-26.

## 1. Conectividad y autenticación

### Wazuh API
- Base URL: https://localhost:55000
- Autenticación: POST /security/user/authenticate
- Mecanismo: usuario y contraseña; respuesta con JWT.
- Consultas posteriores: Authorization: Bearer <token>
- Certificado: config/certs/wazuh-api-cert.pem
- Verificación TLS: validada.

### Wazuh Indexer
- Base URL: https://127.0.0.1:9200
- Autenticación: HTTP Basic.
- Certificado CA: config/certs/wazuh-root-ca.pem
- Verificación TLS: validada.

Las credenciales se cargan desde .env. Nunca deben registrarse contraseñas, JWT ni cabeceras Authorization.

## 2. Agentes

- Método: GET
- Endpoint: /agents
- Estado: validado.
- Resultado observado: 3 agentes.
- Uso: relacionar agent.id con el inventario local.

## 3. Alertas

- Interfaz: Wazuh Indexer.
- Índice: wazuh-alerts-*
- Método: POST
- Endpoint: /wazuh-alerts-*/_search
- Estado: validado.
- Documentos observados durante la inspección: 1769.

Campos observados en _source:
- @timestamp
- timestamp
- agent
- data
- decoder
- full_log
- id
- input
- location
- manager
- predecoder
- rule

Campos relevantes observados:
- timestamp
- agent.id
- agent.name
- rule.id
- rule.level
- rule.description
- rule.firedtimes
- rule.groups
- data

Precaución:
- data depende del tipo de evento.
- full_log puede contener información sensible; no debe almacenarse ni registrarse íntegramente por defecto.
- La muestra inspeccionada correspondió a una alerta de nivel 3. No representa necesariamente todas las estructuras de alertas.

## 4. Vulnerabilidades

- Interfaz: Wazuh Indexer.
- Índice: wazuh-states-vulnerabilities-*
- Método: POST
- Endpoint: /wazuh-states-vulnerabilities-*/_search
- Estado: validado.
- Documentos observados durante la inspección: 1090.

Campos observados en _source:
- agent
- host
- package
- vulnerability
- wazuh

Campos relevantes:
- agent.id
- agent.name
- package.name
- package.version
- package.installed
- vulnerability.id
- vulnerability.severity
- vulnerability.score.base
- vulnerability.score.version
- vulnerability.detected_at
- vulnerability.published_at
- vulnerability.reference
- vulnerability.under_evaluation

Precaución:
- Los documentos del índice representan registros de estado, no necesariamente CVE únicos.
- No interpretar el total de documentos como cantidad de vulnerabilidades únicas o activas.
- Verificar under_evaluation y los demás campos de estado antes de clasificar un hallazgo.
- La muestra inspeccionada presentó CVSS base 8.8 y versión 3.1. Es solo un ejemplo.

## 5. Security Configuration Assessment (SCA)

- Interfaz: Wazuh API.
- Resumen: GET /sca/{agent_id}
- Controles: GET /sca/{agent_id}/checks/{policy_id}
- Estado: ambos endpoints validados.

Campos observados en el resumen de política:
- description
- end_scan
- fail
- hash_file
- invalid
- name
- pass
- policy_id
- references
- score
- start_scan
- total_checks

Campos observados en controles:
- command
- compliance
- condition
- description
- id
- policy_id
- rationale
- reason
- remediation
- result
- rules
- title
- references (presente en algunas respuestas)

Resultados observados:
- passed
- failed

Políticas encontradas:
- Agente 000: cis_ubuntu24-04, 279 controles.
- Agente 001: cis_win11_enterprise, 482 controles.
- Agente 002: cis_ubuntu22-04, 207 controles.

Precauciones:
- La presencia de references no es uniforme.
- Los campos opcionales deben tratarse como ausentes cuando no existan.
- No confundir controles fallidos con vulnerabilidades CVE.
- No asumir que el score de SCA es directamente comparable con el score de riesgo del proyecto.

## 6. Paginación y volumen

La inspección confirmó consultas de búsqueda y lectura, pero no validó todavía:
- Paginación completa de controles SCA.
- Paginación search_after del Indexer.
- Orden estable y cursores incrementales.
- Límites máximos de respuesta de la API.
- Deduplicación de alertas y vulnerabilidades.

Estos aspectos deben probarse antes de implementar la extracción incremental.

## 7. Permisos

Se validó autenticación y lectura de agentes, alertas, vulnerabilidades y SCA.

Todavía no se ha comprobado que las cuentas tengan permisos exclusivamente de lectura. La restricción de escritura debe verificarse por separado y sin ejecutar operaciones destructivas.

## 8. Decisiones para los conectores

1. Separar los conectores de Wazuh API e Indexer.
2. Mantener verificación TLS activa.
3. No registrar secretos ni full_log completo.
4. Tratar los campos opcionales de forma segura.
5. Normalizar alertas, vulnerabilidades y controles SCA por separado.
6. Mantener la identidad del agente y el identificador original de cada hallazgo.
7. Implementar paginación y deduplicación antes de considerar completa la extracción.
8. No modificar los pesos ni umbrales del motor de scoring sin evaluación y justificación.

