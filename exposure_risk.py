"""Risk score of a vulnerability finding and of an asset (0-100).

Order of importance: known exploitation (CISA KEV) first, then the probability
of exploitation (EPSS), then the severity (CVSS). The asset criticality set by
an analyst scales the result. Bands use the same limits as the rest of the SOC
(80 critical, 60 high, 40 medium).
"""

from __future__ import annotations

SEVERITY_FALLBACK = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}
CRITICALITY_FACTOR = {"LOW": 0.85, "MEDIUM": 1.0, "HIGH": 1.1, "CRITICAL": 1.2}
CRITICALITY_VALUES = tuple(CRITICALITY_FACTOR)
VERSION_MATCH_CONFIDENCES = {"version_match", "version_match_distro"}


def risk_band(score: int | float | None) -> str:
    value = score or 0
    if value >= 80:
        return "CRITICAL"
    if value >= 60:
        return "HIGH"
    if value >= 40:
        return "MEDIUM"
    return "LOW"


def finding_risk(
    *,
    cvss_score: float | None,
    cvss_severity: str | None = None,
    epss: float | None = None,
    kev: bool = False,
    kev_ransomware: str | None = None,
    confidence: str = "confirmed",
    criticality: str | None = "MEDIUM",
) -> int:
    score = cvss_score
    if score is None:
        score = SEVERITY_FALLBACK.get((cvss_severity or "").upper(), 4.0)
    value = float(score) * 10

    if kev:
        value = max(value, 90.0) + 5
        if (kev_ransomware or "").lower() == "known":
            value += 5
    if epss is not None:
        if epss >= 0.5:
            value += 10
        elif epss >= 0.1:
            value += 5
    if confidence in VERSION_MATCH_CONFIDENCES:
        # Version seen on the network, not confirmed on the host. Agent
        # findings (confirmed) and check findings (observed) keep their score.
        value -= 10
    value *= CRITICALITY_FACTOR.get((criticality or "MEDIUM").upper(), 1.0)
    if confidence == "version_match_distro":
        # Distribution package: the fix is usually backported without a
        # version change. At most medium until an agent confirms it.
        value = min(value, 59.0)
    return int(round(max(0.0, min(100.0, value))))


def asset_risk(finding_scores: list[int]) -> int:
    """Highest open finding, plus a little for many high findings."""

    if not finding_scores:
        return 0
    top = max(finding_scores)
    many_high = sum(1 for value in finding_scores if value >= 60)
    return int(min(100, top + min(5, max(0, many_high - 1))))
