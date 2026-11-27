# Taxonomía de hallazgos (Paso 3)

Se conservan las **seis categorías** del anteproyecto. El puntaje de riesgo es una capa adicional, no un reemplazo.

| Cód. | Categoría | `finding_type` | Fuente / módulo Wazuh | Señales de mapeo (a verificar con las reglas de la versión instalada) |
|---|---|---|---|---|
| C1 | Red y tráfico | `alert` | Suricata / registros de firewall integrados a Wazuh | `rule.groups` con `suricata`, `ids`, `firewall`, `web`, `attack`; técnicas MITRE de *Discovery* o *Impact* (p. ej. T1046, T1498) |
| C2 | Autenticación | `alert` | Logs de sistema (SSH, RDP, AD) vía agente | `rule.groups` con `authentication_failed`, `authentication_success`, `sshd`, `pam`, `win_authentication_failed`; MITRE T1110 y relacionadas |
| C3 | Integridad de archivos (FIM) | `alert` | Módulo *syscheck* (File Integrity Monitoring) | `rule.groups` con `syscheck`, `syscheck_file`; `syscheck.path` presente |
| C4 | Malware / comportamiento anómalo | `alert` | Reglas de detección, `rootcheck`, reglas de procesos | `rule.groups` con `rootcheck`, `malware`, `virustotal`; MITRE de *Execution*, *Persistence*, *Command and Control*. Las alertas del grupo `vulnerability-detector` no pertenecen a C4 (ver regla 5) |
| C5 | Vulnerabilidades | `vulnerability` | Vulnerability Detection (índice `wazuh-states-vulnerabilities-*`) | Documento con `vulnerability.id` (CVE) |
| C6 | Configuración / cumplimiento | `sca` | Security Configuration Assessment (API del servidor) | Check con `result = failed` |

## Reglas de mapeo

1. Un hallazgo del índice de vulnerabilidades es **siempre** C5; un check SCA fallido es **siempre** C6.
2. Las alertas se asignan a C1–C4 por la **primera** coincidencia en el orden C3 → C2 → C1 → C4 sobre `rule.groups`; el orden está en `config/category_rules.yaml` (por crear) para que sea auditable.
3. Si ninguna regla coincide → `no_clasificado` (no se infiere categoría sin respaldo).
4. Las categorías se asignan **antes** del scoring y no dependen de él.
5. Las alertas de Wazuh *sobre* vulnerabilidades (`data.vulnerability.*` en `wazuh-alerts-*`) son eventos históricos de cambio de estado, no el inventario vigente: para el reporte se usa el índice de estados.

## Escala de criticidad del activo (1–5)

| Nivel | Significado | Criterio de asignación |
|---|---|---|
| 1 | Mínima | Equipo de pruebas sin datos ni servicios relevantes; su compromiso no afecta a otros |
| 2 | Baja | Estación de trabajo de usuario sin información sensible |
| 3 | Media | Equipo con servicios internos de apoyo o datos moderadamente sensibles |
| 4 | Alta | Componente de seguridad o infraestructura de red (firewall) o servidor con datos sensibles |
| 5 | Crítica | Servidor central cuyo compromiso detiene el servicio o expone el dato más sensible del laboratorio |

Cada activo debe llevar una frase de justificación (`criticality_note`).

## Escala de exposición

| Valor | $x_3$ | Definición |
|---|---|---|
| `Aislada` | 0,00 | Sin conectividad hacia otros segmentos ni al exterior |
| `Interna` | 0,25 | Accesible solo desde la LAN del laboratorio |
| `Perimetral` | 0,75 | Borde o DMZ; servicios alcanzables desde otra red |
| `Publica` | 1,00 | Servicio accesible desde Internet |

Valores provisionales; su efecto se revisará en el análisis de sensibilidad.
