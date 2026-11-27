"""Motor de scoring ponderado (ver docs/scoring_specification.md).

S_i = sum_{j in A_i} w_j x_ij / sum_{j in A_i} w_j   (A_i: factores aplicables Y disponibles)
R_i = 100 * S_i
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Mapping, Optional

WEIGHTS: Dict[str, float] = {
    "severity": 0.30,
    "criticality": 0.25,
    "exposure": 0.15,
    "frequency": 0.10,
    "exploitability": 0.20,
}

# Umbrales inferiores (inclusivos) de cada clase superior.
THRESHOLDS = (0.25, 0.50, 0.75)
PRIORITIES = ("Informativo", "Revisar", "Atender pronto", "Atender inmediatamente")

# Peso mínimo disponible para emitir una prioridad (ver especificación §4.3).
MIN_AVAILABLE_WEIGHT = 0.50
DECIMALS = 6


class FindingType(str, Enum):
    ALERT = "alert"                  # categorías: red, autenticación, FIM, malware
    VULNERABILITY = "vulnerability"  # Vulnerability Detection
    SCA = "sca"                      # Security Configuration Assessment


# Factores aplicables por tipo de hallazgo (especificación §4.1).
APPLICABLE: Dict[FindingType, tuple] = {
    FindingType.ALERT: ("severity", "criticality", "exposure", "frequency"),
    FindingType.VULNERABILITY: ("severity", "criticality", "exposure", "exploitability"),
    FindingType.SCA: ("severity", "criticality", "exposure"),
}


class Status(str, Enum):
    SCORED = "scored"
    INSUFFICIENT_DATA = "insufficient_data"  # requiere revisión manual
    NOT_EVALUABLE = "not_evaluable"          # falta la severidad base


@dataclass(frozen=True)
class ScoreResult:
    status: Status
    score: Optional[float]                 # S en [0, 1]
    risk: Optional[float]                  # R = 100 * S
    priority: Optional[str]
    weights_used: Dict[str, float] = field(default_factory=dict)   # pesos renormalizados
    factor_values: Dict[str, float] = field(default_factory=dict)
    excluded: Dict[str, str] = field(default_factory=dict)         # factor -> motivo
    flags: tuple = ()


def classify(score: float) -> str:
    """Clasificación con límites inferiores inclusivos: 0,50 -> 'Atender pronto'."""
    s = round(score, DECIMALS)
    if s < THRESHOLDS[0]:
        return PRIORITIES[0]
    if s < THRESHOLDS[1]:
        return PRIORITIES[1]
    if s < THRESHOLDS[2]:
        return PRIORITIES[2]
    return PRIORITIES[3]


def compute_score(
    finding_type: FindingType,
    factors: Mapping[str, Optional[float]],
    weights: Mapping[str, float] = WEIGHTS,
) -> ScoreResult:
    if abs(sum(weights.values()) - 1.0) > 1e-9 or any(w < 0 for w in weights.values()):
        raise ValueError("los pesos deben ser >= 0 y sumar 1")

    applicable = APPLICABLE[finding_type]
    excluded: Dict[str, str] = {}
    values: Dict[str, float] = {}

    for name in WEIGHTS:
        if name not in applicable:
            excluded[name] = "no_aplica"
            continue
        v = factors.get(name)
        if v is None:
            excluded[name] = "dato_ausente"
            continue
        if not 0.0 <= v <= 1.0:
            raise ValueError(f"factor {name} fuera de [0,1]: {v}")
        values[name] = v

    flags = tuple(f"{n}:{r}" for n, r in excluded.items() if r == "dato_ausente")

    if "severity" not in values:
        return ScoreResult(Status.NOT_EVALUABLE, None, None, None,
                           factor_values=values, excluded=excluded, flags=flags)

    available_weight = sum(weights[n] for n in values)
    if available_weight < MIN_AVAILABLE_WEIGHT - 1e-12:
        return ScoreResult(Status.INSUFFICIENT_DATA, None, None, None,
                           factor_values=values, excluded=excluded,
                           flags=flags + ("revision_manual",))

    used = {n: weights[n] / available_weight for n in values}
    s = round(sum(used[n] * values[n] for n in values), DECIMALS)
    return ScoreResult(Status.SCORED, s, round(100 * s, 4), classify(s),
                       weights_used=used, factor_values=values,
                       excluded=excluded, flags=flags)
