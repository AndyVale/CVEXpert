"""Model responses for offline tests of the active classifier contract."""


def classified(labels, quote="Technical CVE evidence"):
    return {"classifications": [{
        "label": label,
        "confidence": 0.8,
        "evidence": [] if label in ("no_matching_label", "not_enough_information") else [
            {"reference": "NVD", "quote": quote, "explanation": "Supports the selected mechanism."}
        ],
    } for label in labels]}
