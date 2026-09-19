from typing import List, Dict, Any


def compute_risk(findings: List[Dict[str, Any]]) -> tuple:
    if not findings:
        return 0.0, "A+"

    scores = [f.get("cvss_score") or 0 for f in findings]
    max_score = max(scores)
    critical_count = sum(1 for f in findings if f.get("severity") == "critical")
    high_count = sum(1 for f in findings if f.get("severity") == "high")
    medium_count = sum(1 for f in findings if f.get("severity") == "medium")

    risk = max_score + min(critical_count * 0.3, 1.0) + min(high_count * 0.15, 1.0) + min(medium_count * 0.05, 0.5)
    risk = min(risk, 10.0)

    if risk >= 9.0:
        grade = "F"
    elif risk >= 7.0:
        grade = "D"
    elif risk >= 5.0:
        grade = "C"
    elif risk >= 3.0:
        grade = "B"
    elif risk >= 1.0:
        grade = "A"
    else:
        grade = "A+"

    return round(risk, 1), grade