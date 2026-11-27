# Proyecto SIEM + agente de IA (Mecanismos de Seguridad Informática)

**Estado (2026-10-25): fase de diseño.** Wazuh no está desplegado, el agente no está implementado y no hay resultados experimentales. La única pieza ejecutable es un prototipo del cálculo del scoring con pruebas unitarias.

## Contenido

| Archivo | Para qué sirve |
|---|---|
| `docs/decisiones_diseno.md` | Alcance congelado y reconciliación anteproyecto ↔ artículo |
| `docs/requisitos.md` | RF/RNF, trazabilidad con OE1–OE3, preguntas de investigación |
| `docs/taxonomia.md`, `docs/data_dictionary.md`, `config/assets.example.csv` | Modelo de datos, categorías, escalas de criticidad y exposición |
| `docs/scoring_specification.md`, `config/scoring.yaml` | Fórmula, pesos provisionales, datos ausentes, umbrales y ejemplos |
| `docs/integracion_wazuh.md` | Interfaces, autenticación, TLS, errores, registro |
| `docs/test_plan.md` | Pruebas T-01…T-14, escenarios, etiquetado, métricas |
| `docs/auditoria_articulo.md` | Correcciones al artículo actual y verificación de referencias |
| `docs/diagramas/` | Fuentes `.mmd`/`.dot` y figuras `.png`/`.pdf` (flujo, secuencia, clases, arquitectura) |
| `paper/seccion_IV.tex`, `paper/referencias_nuevas.tex` | Sección para integrar al documento IEEE |
| `src/prioritization/`, `tests/` | Prototipo aritmético del scoring y 16 pruebas unitarias |

## Ejecutar las pruebas

```bash
python3 -m unittest discover -s tests -t . -v
```

## Orden de trabajo restante (después de la entrega)

1. Laboratorio: Wazuh + ≥ 3 fuentes + Vulnerability Detection + SCA; inventario real.
2. Conectores y normalizador contra datos reales.
3. Motor de scoring sobre hallazgos reales; catálogo de recomendaciones.
4. Reportes y revisión humana.
5. Banco de escenarios y etiquetas (pauta escrita antes del scoring).
6. Evaluación comparativa y sensibilidad.
7. Discusión, conclusiones, video y manual.

No poner credenciales ni datos reales sin anonimizar en el repositorio.
