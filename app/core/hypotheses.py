import re
from pathlib import Path
from urllib.parse import urlparse
import yaml
from sqlalchemy.orm import Session
from app import models

RULES_PATH = Path("rules/hypotheses.yaml")

def load_hypothesis_rules() -> list:
    if not RULES_PATH.exists():
        return []
    with RULES_PATH.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("rules", [])

def evaluate_program_hypotheses(db: Session, program_id: int) -> int:
    """Evaluate all stored endpoints for a program against YAML triage rules."""
    rules = load_hypothesis_rules()
    if not rules:
        return 0

    endpoints = (
        db.query(models.Endpoint)
        .join(models.Asset)
        .filter(models.Asset.program_id == program_id)
        .all()
    )

    created_count = 0
    for ep in endpoints:
        parsed = urlparse(ep.url)
        path = parsed.path or "/"
        params = ep.params or []

        for rule in rules:
            allowed_statuses = rule.get("status_codes", [])
            if allowed_statuses and ep.status_code not in allowed_statuses:
                continue

            matched = False
            path_pattern = rule.get("path_regex")
            param_pattern = rule.get("param_regex")

            if path_pattern and re.search(path_pattern, path):
                matched = True

            if param_pattern and any(re.search(param_pattern, p) for p in params):
                matched = True

            if not matched:
                continue

            exists = (
                db.query(models.Hypothesis)
                .filter(
                    models.Hypothesis.endpoint_id == ep.id,
                    models.Hypothesis.rule_id == rule["id"],
                )
                .first()
            )
            if exists:
                continue

            db.add(models.Hypothesis(
                program_id=program_id,
                endpoint_id=ep.id,
                rule_id=rule["id"],
                title=rule["title"],
                category=rule["category"],
                confidence=float(rule.get("confidence", 0.5)),
                rationale=rule["rationale"],
                status="open",
            ))
            created_count += 1

    db.commit()
    return created_count
