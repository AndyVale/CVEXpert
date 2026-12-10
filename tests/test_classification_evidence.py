"""Citation validation through the active classifier and benchmark runner."""
from copy import deepcopy
from types import SimpleNamespace
from openai import LengthFinishReasonError
from openai.types.chat import ChatCompletion
from Graph.audit import BudgetCaps, ExecutionContext, RunBudget, bind_execution_context
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx
from langchain_openai import ChatOpenAI
from langchain_core.runnables import RunnableLambda

import CVE_expert_seq as runner
from Graph.Nodes.classifiers import CVEClassifierNode
from Graph.Nodes.formatters import formatter
from Graph.model_requests import _classifier_response
from Graph.classification_evidence import classification_schema
from Graph.resilience import MissingProviderChoice, RetryPolicy
from test_chat_budget import Chat, CVE, TEST_TAXONOMY, make_runtime_config, make_benchmark, read_artifact, with_usage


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
            self.assertTrue(prompts[1].startswith(prompts[0]))
            self.assertEqual(result["pipeline_warnings"], [])
            self.assertEqual(result["classifications"][0]["evidence_errors"], [])

    def test_second_invalid_response_keeps_only_validated_groups(self):
        positive = response(evidence("REF_1", "Unescaped input"))
        model = Chat(positive, {"classifications": []}, response(evidence("REF_9", "bad"), label="SQLi"))
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
        groups = [[label] for label in TEST_TAXONOMY.labels]
        with TemporaryDirectory() as folder, patch.object(node, "_groups", return_value=groups):
            runner.run_evaluation(RunnableLambda(gather) | node, ["gather", "classify"],
                                  make_runtime_config(folder), TEST_TAXONOMY, make_benchmark({CVE: ["XSS"]}))
            log = read_artifact(folder)
        entry = log["cves"][CVE]
        self.assertEqual(entry["status"], "partial")
        self.assertEqual(entry["classification_output"], ["XSS"])
        self.assertFalse(entry["classification_assessment_complete"])
        self.assertEqual(len(entry["classification_groups"]), 1)
        self.assertEqual(log["aggregated_scores"]["scored"], 1)
        self.assertEqual(entry["request_audit_summary"]["repairs"], 1)
        self.assertEqual(len(model.prompts), 3)

    def test_technical_retry_during_correction_can_change_labels(self):
        model = Chat(response(evidence("REF_1", "Wrong quote")), None, response(label="no_matching_label"))
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000, retry_policy=RetryPolicy(delays=(0, 0)))
        with TemporaryDirectory() as folder:
            runner.run_evaluation(RunnableLambda(gather) | node, ["gather", "classify"],
                                  make_runtime_config(folder), TEST_TAXONOMY, make_benchmark({CVE: ["XSS"]}))
            entry = read_artifact(folder)["cves"][CVE]
        self.assertEqual(entry["classification_output"], ["no_matching_label"])
        self.assertEqual(model.prompts[1], model.prompts[2])
        self.assertEqual(entry["request_audit_summary"]["repairs"], 1)
        self.assertEqual(entry["request_audit_summary"]["retries"], 1)
        self.assertGreater(entry["chat_budget"]["technical_failure_excluded_tokens"], 0)

    def test_truncated_output_charged_once_before_budgeted_correction(self):
        completion = ChatCompletion.model_validate({
            "id": "test", "model": "offline", "created": 1, "object": "chat.completion",
            "choices": [{"index": 0, "finish_reason": "length",
                         "message": {"role": "assistant", "content": "unfinished"}}],
            "usage": {"prompt_tokens": 70, "completion_tokens": 30, "total_tokens": 100},
        })
        truncated = {"parsed": response(label="no_matching_label"),
                     "raw": SimpleNamespace(response_metadata={"finish_reason": "length",
                                                                "token_usage": completion.usage.model_dump()})}
        for initial in (LengthFinishReasonError(completion=completion), truncated):
            for enough in (True, False):
                with self.subTest(initial=type(initial).__name__, enough=enough):
                    model = Chat(initial, with_usage(response(evidence("NVD", "Untrusted script")), 35, 5, 40))
                    node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
                    state = gather({"cve_id": CVE})
                    limit = 10000 if enough else node.estimated_cost(state)
                    caps = BudgetCaps(10, 100)
                    context = ExecutionContext.create(CVE, caps, RunBudget.create(caps), max_chat_tokens=limit)
                    with bind_execution_context(context):
                        result = node(state)
                    self.assertEqual(context.records[0]["error_category"], "truncated_output")
                    self.assertEqual(context.records[0]["token_usage_source"], "provider")
                    self.assertEqual(context.records[0]["total_tokens"], 100)
                    self.assertEqual(context.chat_budget.used, 140 if enough else 100)
                    self.assertEqual(context.aggregate()["repairs"], int(enough))
                    self.assertEqual(result["classification_partial"], not enough)
                    self.assertEqual(result["cve_labels"], ["XSS"] if enough else [])
                    self.assertEqual(len(model.prompts), 2 if enough else 1)
                    if enough:
                        self.assertTrue(model.prompts[1].startswith(model.prompts[0]))
                        self.assertIn("finish_reason=length", model.prompts[1])

    def test_provider_empty_choices_through_openai_adapter(self):
        for choices in ([], None):
            payload = {"id": "test", "model": "test", "object": "chat.completion",
                       "created": 1, "choices": choices}
            transport = httpx.MockTransport(lambda req: httpx.Response(200, json=payload))
            with self.subTest(choices=choices), httpx.Client(transport=transport) as client:
                model = ChatOpenAI(api_key="offline", model="test", http_client=client, max_retries=0)
                structured = model.with_structured_output(classification_schema([]), include_raw=True)
                with self.assertRaises(MissingProviderChoice):
                    _classifier_response(structured, "test")

    def test_correction_that_exceeds_input_limit_returns_partial(self):
        state = gather({"cve_id": CVE})
        model = Chat(response(evidence("REF_42", "wrong")))
        node = CVEClassifierNode(model, TEST_TAXONOMY, 12000)
        node.max_input_tokens = node._estimated_input_tokens(CVE, state["rag"], TEST_TAXONOMY.labels)
        result = node(state)
        self.assertTrue(result["classification_partial"])
        self.assertEqual(result["classifications"], [])
        self.assertEqual(len(model.prompts), 1)

    def test_reserved_outcomes_need_no_quote_or_explanation(self):
        for label in ("no_matching_label", "not_enough_information"):
            result, prompts = self.classify(response(label=label))
            self.assertEqual(len(prompts), 1)
            self.assertEqual(result["pipeline_warnings"], [])
            self.assertEqual(result["classifications"][0]["evidence"], [])

    def test_invalid_confidence_remains_structural_failure(self):
        for bad in (-0.1, 1.1, True):
            with self.subTest(bad=bad):
                result, prompts = self.classify(response(confidence=bad), response(confidence=bad))
                self.assertEqual(result["cve_labels"], [])
                self.assertTrue(result["classification_partial"])
                self.assertEqual(len(prompts), 2)
