import json
from pathlib import Path

RULES_PATH = Path(__file__).parent / "config" / "rules.json"


def get_rules():
    return json.loads(RULES_PATH.read_text(encoding="utf-8"))


def score_findings(observed_findings):
    rules = get_rules()
    observed = {item["key"]: item for item in observed_findings}
    findings = []
    checks = []
    score = 0
    for rule in rules["rules"]:
        item = observed.get(rule["key"])
        if item:
            check = {**rule, **item, "weight": rule["weight"]}
            checks.append(check)
            if not item.get("passed", False):
                score += rule["weight"]
                findings.append(check)
    score = min(score, rules["maximum_score"])
    level = next(level["name"] for level in rules["levels"] if score <= level["maximum"])
    return {"score": score, "level": level, "findings": findings, "checks": checks,
            "model_name": rules["model_name"], "maximum_score": rules["maximum_score"],
            "levels": rules["levels"], "rule_count": len(rules["rules"])}
