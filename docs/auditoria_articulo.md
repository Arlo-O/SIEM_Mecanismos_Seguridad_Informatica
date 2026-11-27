# Auditoría del artículo IEEE y del anteproyecto (Paso 7)

Hallazgos revisados directamente sobre el PDF del artículo (segunda entrega) y el anteproyecto (versión 2).

## 1. Correcciones obligatorias en el artículo

| # | Ubicación | Problema | Acción |
|---|---|---|---|
| 1 | Introducción, párrafos 2 y 3 | Hay **4 marcadores `[?]`** sin resolver: priorización por aprendizaje por refuerzo en ataques multietapa; clasificación de tráfico con MITRE ATT&CK; CVSS enriquecido con contexto mediante aprendizaje automático; gestión de vulnerabilidades con aprendizaje por refuerzo profundo | Identificar cada fuente real, verificar que respalda lo afirmado y añadirla a la bibliografía. **No inventar referencias.** Si no se encuentra la fuente, eliminar o suavizar la afirmación |
| 2 | Resumen | Encabezado repetido ("Resumen—Resumen –", "Resumen—Abstract –") | Dejar "Resumen" y "Abstract" |
| 3 | Resumen/Abstract | Menciona solo cuatro factores (omite frecuencia) | Alinear con los cinco factores de la Sección III-C |
| 4 | Sección II (párrafo introductorio) vs. cierre de II-C | Se anuncian **tres** ejes (A, B, C) y el cierre habla de **cuatro** cuerpos de trabajo | Unificar en tres |
| 5 | II-A, segundo párrafo | "En la misma línea, Ban et al. [1] evalúan experimentalmente **su marco**" sin haber descrito antes el marco; además afirma una reducción "sustancial" de alertas sin cifras | Añadir una frase previa que describa el marco de [1] y **verificar en el artículo original** qué reporta antes de conservar "sin comprometer la tasa de detección" |
| 6 | III-B | CICIDS2017 "ya validado en trabajos afines [3], [4]" | Verificar que [3] y [4] realmente usan CICIDS2017; si no, corregir o citar la fuente correcta. No equiparar sus flujos con alertas/CVE/SCA de Wazuh |
| 7 | III-D, Ec. (2) | $y=Xw+\varepsilon$ presenta el scoring como regresión con error | Sustituir por la formulación de IV-D (suma ponderada normalizada, sin $\varepsilon$) |
| 8 | III-D, Ec. (3) | $\hat y=f(Wx+b)$ con softmax **no** describe un Random Forest | Sustituir por $\hat y_i=\operatorname{RandomForest}(x_i)$ (IV-E) |
| 9 | III-D | Afirma que [3] identifica Random Forest como el mejor balance precisión/interpretabilidad | Verificar en [3]; la revisión no necesariamente lo concluye en esos términos |
| 10 | III-D/III-E/III-F | Evaluación y despliegue duplican el contenido que ahora cubre la Sección IV | Mantener III como metodología general y remitir a IV para el detalle; no repetir ecuaciones |
| 11 | Figura 1 | Diagrama de clases anterior (`RecommendationAgent`, `WazuhAPIClient` único, `getVulnerabilities()`) no coincide con los módulos y las dos interfaces de Wazuh | Reemplazar por `docs/diagramas/03_clases.pdf` |
| 12 | III-E | Compara "MTTD" como si el agente lo mejorara | Separar MTTD (detección, de Wazuh) de tiempo de triage (del agente) |
| 13 | Referencia [6] | Autores incompletos ("Ismail, R. Kurnia, …") | Revisar la identidad bibliográfica del DOI 10.3390/info16050365 |
| 14 | Bibliografía | No hay documentación de Wazuh ni referencias de CVSS/MITRE ATT&CK | Añadir `paper/referencias_nuevas.tex` (verificar fechas de acceso y versión) |
| 15 | Resumen | Ya está redactado como propuesta; mantener ese tono | No agregar resultados hasta tener datos medidos |

## 2. Lista de verificación de cada referencia

Para cada una de [1]–[6] y las nuevas, anotar en una hoja: identidad bibliográfica (autores, título, año, revista, volumen, páginas, DOI), acceso a la fuente, relación con el proyecto, exactitud de la afirmación (incluidas cifras) y decisión de diseño que sustenta.

| Ref. | Decisión de diseño que sustenta (propuesta) | Pendiente de verificar |
|---|---|---|
| [1] Ban et al. | Fatiga de alertas; punto de comparación **cualitativo** | Cifras de reducción de alertas; condiciones experimentales |
| [2] González-Granadillo et al. | Papel del SIEM y dependencia de reglas | Alcance de "infraestructuras críticas" |
| [3] Pinto et al. | Modelos de ensamble para IDS (extensión RF) | Que concluya lo que se afirma sobre RF y que use CICIDS2017 |
| [4] Tendikov et al. | Conexión de un clasificador a la salida de un SIEM | Qué SIEM y datos usa realmente |
| [5] Zeng et al. | Priorización contextual más allá de CVSS (factores criticidad/exposición) | Que sustente exposición y explotabilidad como factores |
| [6] Ismail et al. | Agente con supervisión humana | Alcance real de su propuesta |

No se deben usar cifras de otros estudios como si fueran comparables con las del laboratorio salvo que condiciones, métricas y poblaciones lo sean.

## 3. Diferencias anteproyecto ↔ artículo

Ver la tabla de reconciliación en `decisiones_diseno.md` §2. Cambios a registrar en el artículo: título justificado, escala $S\in[0,1]$ con equivalente $R\in[0,100]$, bandas de severidad Wazuh como elemento de visualización, módulo de reportes como parte obligatoria del alcance, Random Forest exploratorio.

## 4. Cómo integrar la Sección IV

1. Insertar `paper/seccion_IV.tex` después de la Sección III (o fusionar III-D/E/F según lo anterior).
2. Copiar `docs/diagramas/*.pdf` junto al `.tex` y ajustar las rutas de `\includegraphics`.
3. Añadir `paper/referencias_nuevas.tex` al final de `thebibliography` y verificar que las claves `\cite{...}` coinciden con las de su archivo principal (las de [1]–[6] están en el `.tex` como `\cite{ban2023}`, `\cite{pinto2023}`, etc.; ajústelas a sus claves reales).
4. Eliminar la figura y las ecuaciones antiguas de la Sección III.
5. Compilar y revisar numeración de figuras, tablas y ecuaciones.
