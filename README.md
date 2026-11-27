# SIEM con mecanismos de seguridad informática y priorización asistida por IA

Prototipo académico de integración con **Wazuh** para la recopilación, clasificación y priorización heurística de hallazgos de seguridad mediante información de alertas, vulnerabilidades y controles de configuración.

## Estado del proyecto

**Prototipo funcional ejecutado en laboratorio.**

El sistema integra información de Wazuh mediante su API y Wazuh Indexer. Los registros obtenidos se normalizan, se asocian con activos del inventario, se clasifican según una taxonomía de seguridad y se procesan mediante un motor de puntuación para apoyar la priorización de hallazgos.

La implementación se ejecutó en un entorno con tres agentes administrados por Wazuh:

- Ubuntu Server 22.04.
- Windows 11.
- Ubuntu 24.04 (servidor Wazuh).

## Funcionalidades implementadas

- Consulta de alertas mediante Wazuh Indexer.
- Consulta de vulnerabilidades mediante el índice de estados de Wazuh.
- Consulta de políticas y controles SCA mediante Wazuh API.
- Paginación de resultados mediante Point in Time (PIT) y `search_after`.
- Asociación de hallazgos con activos mediante el inventario.
- Clasificación mediante las categorías C1–C6 y `no_clasificado`.
- Extracción de características para el cálculo de puntuaciones.
- Priorización heurística según severidad, criticidad, exposición y otros factores disponibles.
- Gestión explícita de datos ausentes y hallazgos no evaluables.
- Exportación de resultados a CSV.
- Generación de gráficas estadísticas a partir de los resultados.

## Arquitectura del procesamiento

1. **Adquisición:** consulta de las fuentes de información de Wazuh.
2. **Normalización:** transformación de los registros a una estructura común.
3. **Asociación:** vinculación de los hallazgos con los activos del inventario.
4. **Clasificación:** asignación de categorías según la evidencia disponible.
5. **Extracción de características:** obtención de los factores utilizados por el motor de puntuación.
6. **Priorización:** cálculo de puntuaciones y asignación de prioridades.
7. **Exportación:** generación de archivos CSV y gráficas para el análisis de resultados.

## Categorías de clasificación

| Categoría | Descripción |
|---|---|
| C1 | Red y tráfico |
| C2 | Autenticación y control de acceso |
| C3 | Integridad de archivos |
| C4 | Malware y anomalías |
| C5 | Vulnerabilidades |
| C6 | Configuración y cumplimiento |
| No clasificado | Evidencia insuficiente para una asignación precisa |

## Resultados de la ejecución en laboratorio

En una ejecución del pipeline se obtuvieron los siguientes resultados:

| Indicador | Resultado |
|---|---:|
| Registros procesados | 2.424 |
| Alertas | 778 |
| Vulnerabilidades | 1.090 |
| Controles SCA fallidos | 556 |
| Registros puntuados | 2.423 |
| Registros no evaluables | 1 |

La clasificación y priorización se documentan en el artículo del proyecto. Estos resultados corresponden a una ejecución específica del laboratorio y no representan una evaluación general del rendimiento de Wazuh.

## Tecnologías utilizadas

- Python.
- Wazuh 4.14.11.
- Wazuh API.
- Wazuh Indexer.
- Ubuntu 24.04.
- Windows Subsystem for Linux (WSL2).
- Requests.
- Matplotlib.
- unittest.

## Estructura del repositorio

```text
.
├── config/
│   ├── assets.csv
│   └── scoring.yaml
├── docs/
│   └── figures/
├── scripts/
│   ├── generate_charts.py
│   └── ...
├── src/
│   ├── connectors/
│   ├── prioritization/
│   └── pipeline.py
├── tests/
├── results/
├── .env.example
├── .gitignore
└── requirements.txt
```

Los resultados generados se almacenan localmente en `results/`, carpeta excluida del control de versiones.

## Requisitos

- Python 3.
- Wazuh desplegado y accesible.
- Acceso a Wazuh API y Wazuh Indexer.
- Credenciales con permisos de lectura para las fuentes consultadas.

## Configuración

Clonar el repositorio:

```bash
git clone https://github.com/Arlo-O/SIEM_Mecanismos_Seguridad_Informatica.git
cd SIEM_Mecanismos_Seguridad_Informatica
```

Crear y activar un entorno virtual:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Instalar dependencias:

```bash
pip install -r requirements.txt
```

Configurar las variables de entorno a partir de `.env.example` y completar las credenciales y direcciones correspondientes al entorno Wazuh.

Revisar el inventario de activos en `config/assets.csv` y ajustar sus identificadores a los agentes del laboratorio.

## Ejecución

Ejecutar el pipeline:

```bash
PYTHONPATH=. python -m src.pipeline
```

Generar las gráficas:

```bash
python scripts/generate_charts.py
```

Los resultados se exportan a:

```text
results/findings.csv
results/figures/
```

## Pruebas

Ejecutar las pruebas unitarias:

```bash
PYTHONPATH=. python -m unittest discover -s tests -t . -v
```

## Limitaciones

- El motor de priorización utiliza ponderaciones y umbrales heurísticos que todavía no han sido validados experimentalmente.
- La severidad asignada a los controles SCA es provisional.
- La disponibilidad de factores como frecuencia y explotabilidad depende de la evidencia proporcionada por las fuentes.
- La clasificación depende de las reglas implementadas y puede dejar registros sin clasificar.
- La priorización constituye un mecanismo de apoyo a la revisión, no una medición de riesgo validada ni una predicción de explotación.

## Seguridad

No publicar credenciales, tokens, claves privadas, certificados sensibles ni registros operativos sin anonimizar.

El archivo `.env` y los resultados locales del laboratorio deben permanecer fuera del repositorio público.

## Autor

**Arlo-O**

Proyecto académico de Mecanismos de Seguridad Informática.
