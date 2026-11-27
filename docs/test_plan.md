# Plan de pruebas y evaluación (Paso 8)

Estado: **plan**. Las pruebas T-01, T-02, T-03, T-04, T-05 (parte de datos), T-06 y T-07 tienen una versión unitaria sobre el prototipo aritmético del scoring (`tests/test_scoring_engine.py`, 16 pruebas, todas pasan). No existen aún pruebas contra Wazuh ni con datos del laboratorio.

## 1. Matriz de pruebas

| ID | Escenario | Comportamiento esperado | RF | Nivel | Estado |
|---|---|---|---|---|---|
| T-01 | Alerta válida con activo conocido | Se normaliza y recibe puntaje (EJ-1: 0,709375, Atender pronto) | RF-02, RF-04, RF-05 | Unitaria | Prototipo aritmético verificado; falta con datos reales |
| T-02 | Vulnerabilidad con CVE y CVSS | Incorpora severidad y activo (EJ-2: 0,868333) | RF-02, RF-05 | Unitaria | Ídem |
| T-03 | Fallo SCA | Categoría C6; no usa frecuencia ni explotabilidad; aparece en el reporte (EJ-4) | RF-02, RF-07 | Unitaria + integración | Aritmética verificada; reporte pendiente |
| T-04 | Activo desconocido | Se registra `activo_desconocido`; no se inventa criticidad; alerta → `insufficient_data` | RF-04 | Unitaria | Aritmética verificada |
| T-05 | Error de API o campo incompleto | Se registra y no se descarta el lote | RF-01, RNF-03 | Unitaria + integración | Parte de datos verificada; conector pendiente |
| T-06 | Puntaje exactamente 0,50 | Prioridad "Atender pronto" | RF-05 | Unitaria | Verificada |
| T-07 | Dos hallazgos distintos | Puntajes reproducibles y datos que explican la diferencia (EJ-5) | RF-05, RNF-02 | Unitaria | Verificada |
| T-08 | Reporte de un periodo | Agrupa por activo, muestra prioridad y evidencia | RF-07 | Integración | Pendiente |
| T-09 | Conectividad y permisos | Autenticación correcta/errónea; el usuario de servicio no puede escribir | RF-01, RNF-05 | Integración | Pendiente |
| T-10 | Duplicados y registros malformados | Duplicado descartado por `finding_id`; malformado rechazado con motivo | RF-02, RNF-03 | Unitaria | Pendiente |
| T-11 | Mapeo de categorías | Cada muestra cae en la categoría esperada o en `no_clasificado` | RF-03 | Unitaria | Pendiente |
| T-12 | Recomendaciones | Cada categoría × prioridad tiene recomendación; sin recomendación vacía | RF-06 | Unitaria | Pendiente |
| T-13 | Revisión humana | La decisión del analista se guarda sin alterar el hallazgo original | RF-08 | Integración | Pendiente |
| T-14 | Comparación de enfoques | Mismos hallazgos y referencia para el SIEM base y el agente | RF-09 | Experimento | Pendiente |

## 2. Cómo ejecutar lo que ya existe

```bash
python3 -m unittest discover -s tests -t . -v
```

## 3. Banco de escenarios del laboratorio (Fase B-5)

| Escenario | Categoría | Generación (solo en el laboratorio autorizado) | Evidencia esperada de Wazuh | Etiqueta de referencia |
|---|---|---|---|---|
| ES-01 Fuerza bruta SSH | C2 | Intentos fallidos repetidos contra `srv-lab` | Alertas de autenticación fallida / ráfaga | Por pauta |
| ES-02 Acceso con cuenta válida fuera de horario | C2 | Inicio de sesión programado | Alertas de autenticación exitosa | Por pauta |
| ES-03 Escaneo de puertos | C1 | Escaneo desde un host del laboratorio | Alertas de red (si Suricata está integrado) | Por pauta |
| ES-04 Modificación de archivo vigilado | C3 | Cambiar un archivo crítico monitoreado | Alerta syscheck | Por pauta |
| ES-05 Proceso/conexión sospechosa de prueba | C4 | Archivo de prueba inocuo (p. ej. EICAR) o script benigno | Alertas de malware/rootcheck | Por pauta |
| ES-06 Software con CVE conocido | C5 | Instalar un paquete antiguo en una VM aislada | Documento en índice de vulnerabilidades | Por pauta |
| ES-07 Configuración débil | C6 | Parámetro contrario a un benchmark CIS en una VM | Check SCA fallido | Por pauta |
| ES-08 Ruido benigno | varias | Tareas administrativas normales | Alertas de bajo nivel | Por pauta |

La disponibilidad de cada escenario depende de las integraciones que se logren configurar (p. ej. Suricata). Lo que no se pueda generar se reporta como no cubierto.

## 4. Etiquetado de referencia

1. Redactar la **pauta** antes de ejecutar el scoring: para cada escenario, qué prioridad debería recibir y por qué (impacto sobre el activo, evidencia, explotabilidad).
2. Etiquetar cada hallazgo con la pauta, sin ver el puntaje del agente.
3. Revisión por una segunda persona de una muestra (p. ej. 20 %) y cálculo de concordancia (kappa de Cohen).
4. Congelar etiquetas y conjunto de prueba; separar un subconjunto para calibrar pesos y otro para evaluar.

## 5. Métricas

| Métrica | Definición | Comparación |
|---|---|---|
| Precisión, *recall*, F1 por clase y macro-F1 | Prioridad asignada vs. etiqueta | Base: prioridad derivada de `rule.level`/CVSS con bandas fijas; Agente: prioridad del scoring |
| Matriz de confusión | 4×4 | Ambos |
| Correlación de rangos (Spearman) | Orden asignado vs. orden de referencia | Ambos |
| Cobertura de críticos | % de vulnerabilidades críticas de referencia en las dos clases más altas | Ambos |
| Tiempo de triage | Del hallazgo a la decisión de prioridad (medido en el flujo del analista) | Con y sin agente |
| MTTD | Del evento al registro de la alerta en Wazuh | Solo se reporta; el agente no lo modifica |
| Sensibilidad | % de hallazgos que cambian de clase al variar cada peso ±20 % | Solo agente |
| Estabilidad | Repetir N ejecuciones y reportar variabilidad | Ambos |

**Línea base para la comparación:** prioridad derivada de la severidad nativa con bandas equivalentes (Wazuh `rule.level` 0–15 y CVSS 0–10 mapeados a las mismas cuatro clases con umbrales fijos y declarados). Se debe publicar el mapeo usado.

**Sobre falsos positivos:** como el agente no altera lo que Wazuh detecta, la "tasa de falsos positivos" se define como la proporción de hallazgos de etiqueta *Informativo* que reciben *Atender pronto* o *Atender inmediatamente* (sobre-priorización), y se reporta con esa definición explícita.

## 6. Criterios de aceptación por fase

| Fase | Criterio |
|---|---|
| 1 Laboratorio | Datos verificables de ≥ 3 fuentes; Vulnerability Detection y SCA devuelven resultados |
| 2 Ingesta | Conectores consultan fuentes reales y normalizan respuestas reales (T-05, T-09, T-10) |
| 3 Motor | Pruebas unitarias cubren reglas, umbrales y datos ausentes (T-01…T-07) |
| 4 Reportes | Se produce y revisa un reporte generado por el software (T-08, T-13) |
| 5 Banco de pruebas | Cada escenario con expectativa y etiqueta defendible |
| 6 Evaluación | Métricas reproducibles desde datos y parámetros registrados (T-14) |
| 7 Cierre | Cada afirmación de la discusión se enlaza a un resultado observado |
