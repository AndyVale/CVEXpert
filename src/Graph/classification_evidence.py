"""Structured classifier output and source-local quotation checks."""

from Definitions.fixtures import TaxonomyLabel

RESERVED = {"not_enough_information", "no_matching_label"}


def classification_schema(labels: list[TaxonomyLabel]) -> dict:
    allowed = [label.id for label in labels] + ["no_matching_label", "not_enough_information"]
    evidence = {
        "type": "object", "additionalProperties": False,
        "properties": {key: {"type": "string"} for key in ("reference", "quote", "explanation")},
        "required": ["reference", "quote", "explanation"],
    }
    item = {
        "type": "object", "additionalProperties": False,
        "properties": {
            "label": {"type": "string", "enum": allowed},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "evidence": {"type": "array", "items": evidence},
        },
        "required": ["label", "confidence", "evidence"],
    }
    return {
        "type": "object", "title": "CVEClassification", "additionalProperties": False,
        "properties": {"classifications": {"type": "array", "items": item, "minItems": 1}},
        "required": ["classifications"],
    }


def read_classifications(result: object) -> list[dict]:
    items = result.get("classifications") if isinstance(result, dict) else None
    if not isinstance(items, list) or not items:
        raise ValueError("Return a non-empty classifications array")
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Each classification must be an object")
        confidence = item.get("confidence")
        if type(confidence) not in (int, float) or not 0 <= confidence <= 1:
            raise ValueError("confidence must be a number from 0 to 1")
        if not isinstance(item.get("evidence"), list):
            raise ValueError("evidence must be an array")
        for citation in item["evidence"]:
            if not isinstance(citation, dict) or not all(
                isinstance(citation.get(key), str) for key in ("reference", "quote", "explanation")
            ):
                raise ValueError("Each evidence item needs reference, quote and explanation strings")
    return items


def check_evidence(items: list[dict], sources: dict[str, str]) -> list[str]:
    """Record problems by position without interpreting or echoing model prose."""
    problems = []
    for item in items:
        issues = []
        positive = item["label"] not in RESERVED
        if positive and not item["evidence"]:
            issues.append("at least one citation is required")
        for index, citation in enumerate(item["evidence"], 1):
            source = sources.get(citation["reference"])
            if source is None:
                issues.append(f"evidence {index}: unknown reference")
            elif not citation["quote"].strip() or citation["quote"] not in source:
                issues.append(f"evidence {index}: quote must occur verbatim in that reference")
            if positive and not citation["explanation"].strip():
                issues.append(f"evidence {index}: explain why the quote supports the label")
        if not issues:
            item["evidence_errors"] = []
        problems.extend(f"{item['label']}: {issue}" for issue in issues)
    return problems
