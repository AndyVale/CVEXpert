"""Citation validation through the active classifier and benchmark runner."""
from copy import deepcopy
from tempfile import TemporaryDirectory
import unittest

from langchain_core.runnables import RunnableLambda

import CVE_expert_seq as runner
from Graph.Nodes.classifiers import CVEClassifierNode
from Graph.Nodes.formatters import formatter
from Graph.errors import PipelineStageError
from test_chat_budget import Chat, CVE, TEST_TAXONOMY, make_runtime_config, make_benchmark, read_artifact


def evidence(ref, quote):
    return {"reference": ref, "quote": quote, "explanation": "The excerpt describes script execution."}


def response(*citations, label="XSS", confidence=0.75):
    return {"classifications": [{"label": label, "confidence": confidence, "evidence": list(citations)}]}


def gather(state):
    return formatter({**state, "nvd_description": "Untrusted script executes.",
                      "summaries": {"https://source.test/1": "Unescaped input.",
                                    "https://source.test/2": "Browser executes the payload."}})


class EvidenceTests(unittest.TestCase):
    def classify(self, *outputs):
        model = Chat(*outputs)
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
        return node(gather({"cve_id": CVE})), model.prompts

    def test_multiple_summary_citations_and_nvd(self):
        for citations in ([evidence("REF_2", "executes the payload"), evidence("REF_1", "Unescaped input")],
                          [evidence("NVD", "Untrusted script")]):
            result, prompts = self.classify(response(*citations))
            self.assertEqual(len(prompts), 1)
            item, = result["classifications"]
            self.assertEqual(item["evidence"], citations)
            self.assertEqual(item["evidence_errors"], [])
            self.assertEqual(result["reference_urls"]["REF_2"], "https://source.test/2")
            self.assertEqual(result["labels_confidence"], {"XSS": 0.75})

    def test_citation_repair_sees_sources_and_corrects_wrong_attribution(self):
        correct = response(evidence("REF_1", "Unescaped input"))
        for bad in (response(), response(evidence("REF_2", "Unescaped input")),
                    response(evidence("REF_99", "Unescaped input"))):
            result, prompts = self.classify(bad, deepcopy(correct))
            self.assertEqual(len(prompts), 2)
            self.assertIn('"REF_1": "Unescaped input."', prompts[1])
            self.assertEqual(result["pipeline_warnings"], [])
            self.assertEqual(result["classifications"][0]["evidence_errors"], [])

    def test_second_bad_reference_is_retained_and_scores_once(self):
        last = evidence("REF_9", "Last attempted quotation")
        model = Chat(response(evidence("REF_1", "Wrong quote")), response(last))
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
        with TemporaryDirectory() as folder:
            runner.run_evaluation(RunnableLambda(gather) | node, ["gather", "classify"],
                                  make_runtime_config(folder), TEST_TAXONOMY, make_benchmark({CVE: ["XSS"]}))
            log = read_artifact(folder)
        entry = log["cves"][CVE]
        item, = entry["classifications"]
        self.assertEqual(item["evidence"], [last])
        self.assertIn("unknown reference", item["evidence_errors"][0])
        self.assertEqual(entry["status"], "degraded")
        self.assertEqual(entry["classification_output"], ["XSS"])
        self.assertEqual(log["aggregated_scores"]["scored"], 1)
        self.assertEqual(entry["request_audit_summary"]["repairs"], 1)
        self.assertEqual(len(model.prompts), 2)

    def test_reserved_outcomes_need_no_quote_or_explanation(self):
        for label in ("no_matching_label", "not_enough_information"):
            result, prompts = self.classify(response(label=label))
            self.assertEqual(len(prompts), 1)
            self.assertEqual(result["pipeline_warnings"], [])
            self.assertEqual(result["classifications"][0]["evidence"], [])

    def test_invalid_confidence_remains_structural_failure(self):
        for bad in (-0.1, 1.1, True):
            with self.subTest(bad=bad), self.assertRaises(PipelineStageError):
                self.classify(response(confidence=bad), response(confidence=bad))
