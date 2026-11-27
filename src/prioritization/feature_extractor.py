"""Normalización de factores al intervalo [0, 1] (ver docs/scoring_specification.md, sección 3).

Todas las funciones devuelven None cuando el dato no está disponible.
None significa "sin información"; nunca se interpreta como "sin riesgo".
"""
from __future__ import annotations

from typing import Optional

# Escala de exposición documentada (provisional, ver especificación §3.3).
EXPOSURE_SCALE = {
    "aislada": 0.00,     # sin conectividad hacia otros segmentos ni hacia el exterior
    "interna": 0.25,     # accesible solo desde la LAN
    "perimetral": 0.75,  # en el borde / DMZ / con servicios alcanzables desde otra red
    "publica": 1.00,     # servicio accesible desde Internet
}

CRITICALITY_MIN, CRITICALITY_MAX = 1, 5
WAZUH_LEVEL_MAX = 15
CVSS_MAX = 10.0


def severity_from_rule_level(level: Optional[int]) -> Optional[float]:
    """Alertas: rule.level (0-15) / 15."""
    if level is None:
        return None
    if not 0 <= level <= WAZUH_LEVEL_MAX:
        raise ValueError(f"rule.level fuera de rango: {level}")
    return level / WAZUH_LEVEL_MAX


def severity_from_cvss(score: Optional[float]) -> Optional[float]:
    """Vulnerabilidades: CVSS base (0.0-10.0) / 10."""
    if score is None:
        return None
    if not 0.0 <= score <= CVSS_MAX:
        raise ValueError(f"CVSS fuera de rango: {score}")
    return score / CVSS_MAX


def criticality_from_inventory(value: Optional[int]) -> Optional[float]:
    """Criticidad del inventario (1-5) / 5. Activo desconocido -> None."""
    if value is None:
        return None
    if not CRITICALITY_MIN <= value <= CRITICALITY_MAX:
        raise ValueError(f"criticidad fuera de rango: {value}")
    return value / CRITICALITY_MAX


def exposure_from_inventory(value: Optional[str]) -> Optional[float]:
    """Exposición según EXPOSURE_SCALE. Activo desconocido -> None."""
    if value is None:
        return None
    key = value.strip().lower()
    if key not in EXPOSURE_SCALE:
        raise ValueError(f"exposición no documentada: {value!r}")
    return EXPOSURE_SCALE[key]


def frequency_from_count(n: Optional[int], k: int = 10) -> Optional[float]:
    """Frecuencia: min(n/k, 1), n = eventos comparables en la ventana, k = saturación."""
    if n is None:
        return None
    if n < 0 or k <= 0:
        raise ValueError("n debe ser >= 0 y k > 0")
    return min(n / k, 1.0)


def exploitability_from_evidence(status: Optional[str]) -> Optional[float]:
    """'known' -> 1.0; 'none_found' (se consultó y no hay evidencia) -> 0.0;
    'unknown' / None (no se pudo comprobar) -> None.
    """
    if status is None or status == "unknown":
        return None
    if status == "known":
        return 1.0
    if status == "none_found":
        return 0.0
    raise ValueError(f"estado de explotabilidad no válido: {status!r}")
