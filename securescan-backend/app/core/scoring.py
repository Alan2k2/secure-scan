from dataclasses import dataclass
from enum import StrEnum


class PriorityTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class PriorityScoreResult:
    score: float
    tier: PriorityTier
    vulnerability_severity: float
    asset_exposure: float
    business_criticality: float
    detection_confidence: float


def compute_business_priority(
    vulnerability_severity: float,
    asset_exposure: float,
    business_criticality: float,
    detection_confidence: float,
) -> PriorityScoreResult:
    """
    Internal business-priority heuristic from SecureScan blueprint (p. 12):
        P = 0.5*V + 0.2*E + 0.2*A + 0.1*C
    All component inputs must be in [0.0, 10.0].
    Thresholds: 0-3.9 Low, 4-6.9 Medium, 7-8.9 High, 9-10 Critical.
    CVSS 4.0 severity and detection confidence are stored separately.
    """
    for name, val in (
        ("vulnerability_severity", vulnerability_severity),
        ("asset_exposure", asset_exposure),
        ("business_criticality", business_criticality),
        ("detection_confidence", detection_confidence),
    ):
        if not (0.0 <= val <= 10.0):
            raise ValueError(f"{name} must be between 0.0 and 10.0, got {val}")

    raw = (
        0.5 * vulnerability_severity
        + 0.2 * asset_exposure
        + 0.2 * business_criticality
        + 0.1 * detection_confidence
    )
    score = round(raw, 2)

    if score >= 9.0:
        tier = PriorityTier.CRITICAL
    elif score >= 7.0:
        tier = PriorityTier.HIGH
    elif score >= 4.0:
        tier = PriorityTier.MEDIUM
    else:
        tier = PriorityTier.LOW

    return PriorityScoreResult(
        score=score,
        tier=tier,
        vulnerability_severity=vulnerability_severity,
        asset_exposure=asset_exposure,
        business_criticality=business_criticality,
        detection_confidence=detection_confidence,
    )
