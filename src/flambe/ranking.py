"""Priority rules (design doc section 7). Kept simple on purpose, so an analyst can
explain any ranking to an app owner in one breath.

P1  On CISA KEV, or EPSS percentile >= p1_epss_percentile on an internet-facing app
P2  CVSS >= p2_cvss with a fixed version available, or EPSS percentile >= p2_epss_percentile
P3  Any other known vulnerability
P4  Outdated with no known vulnerability (Phase 3)

Phase 1 has KEV only; EPSS and CVSS arrive in Phase 2 and plug into the same function.
Thresholds live in the `setting` table, not in code.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from .models import Setting

DEFAULTS: dict[str, float] = {
    "p1_epss_percentile": 0.95,
    "p2_cvss": 7.0,
    "p2_epss_percentile": 0.90,
}


def load_thresholds(session: Session) -> dict[str, float]:
    out = dict(DEFAULTS)
    for row in session.query(Setting).filter(Setting.key.in_(DEFAULTS.keys())):
        try:
            out[row.key] = float(row.value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            pass
    return out


@dataclass
class Facts:
    kev: bool = False
    epss_percentile: float | None = None
    cvss_score: float | None = None
    has_fix: bool = False
    internet_facing: bool = False
    outdated_only: bool = False


def priority(f: Facts, t: dict[str, float] | None = None) -> tuple[int, str]:
    t = t or DEFAULTS
    if f.outdated_only:
        return 4, "Outdated, with no known vulnerability."
    if f.kev:
        return 1, "On the CISA Known Exploited Vulnerabilities list."
    if (
        f.internet_facing
        and f.epss_percentile is not None
        and f.epss_percentile >= t["p1_epss_percentile"]
    ):
        return 1, (
            f"EPSS percentile {f.epss_percentile:.0%} on an internet-facing app "
            f"(threshold {t['p1_epss_percentile']:.0%})."
        )
    if f.cvss_score is not None and f.cvss_score >= t["p2_cvss"] and f.has_fix:
        return 2, f"CVSS {f.cvss_score:.1f} with a fixed version available."
    if f.epss_percentile is not None and f.epss_percentile >= t["p2_epss_percentile"]:
        return 2, f"EPSS percentile {f.epss_percentile:.0%}."
    return 3, "Known vulnerability, not on KEV."
