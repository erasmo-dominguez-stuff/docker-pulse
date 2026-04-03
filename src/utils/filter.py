"""Filter vulnerability lists by severity and fix availability."""

from src.schema.vulnerability import Vulnerability

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"]


def filter_vulnerabilities(
    vulnerabilities: list[Vulnerability],
    severities: list[str] | None = None,
    fix_only: bool = False,
) -> list[Vulnerability]:
    """Return a filtered copy of *vulnerabilities*.

    Args:
        vulnerabilities: Full list to filter.
        severities: If provided, keep only entries whose severity (lowercase)
            is in this list.  ``None`` means no severity filter.
        fix_only: If ``True``, drop entries where ``fixed_in`` is ``None``.
    """
    result = list(vulnerabilities)

    if severities:
        allowed = {s.lower() for s in severities}
        result = [v for v in result if v.severity.lower() in allowed]

    if fix_only:
        result = [v for v in result if v.fixed_in is not None]

    return result
