"""Offline chat-budget tests through the model, pipeline, and CLI entry points."""

from dataclasses import replace
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from classifier_responses import classified
import unittest
from unittest.mock import patch

import httpx
from langchain_core.runnables import RunnableLambda

import CVE_expert_seq as runner
from Definitions.config import RuntimeConfigurationError, load_runtime_config
from Definitions.fixtures import load_taxonomy
from Graph.Nodes.classifiers import CVEClassifierNode
from Graph.Nodes.formatters import formatter
from Graph.Nodes.summarizers import CVEAwareSummarizerNode
from Graph.audit import (
    BudgetCaps,
    ChatBudgetExceeded,
    ExecutionContext,
    RunBudget,
    bind_execution_context,
    current_execution_context,
)
from Graph.model_requests import estimated_structured_input_tokens
from Graph.resilience import GeminiKeys, RetryPolicy, execute_with_retry
from test_config import VALID_CONFIG
from test_linear_pipeline import TEST_TAXONOMY, make_benchmark, make_runtime_config


CVE = "CVE-2024-0001"
OTHER = "CVE-2024-0002"
EVIDENCE = {"cve_id": CVE, "nvd_description": "NVD evidence", "cwe_context": "CWE evidence"}
SUCCESS = classified(["XSS"], "NVD evidence")
SUMMARY = {"is_cve_related": True, "summary": "Additional evidence."}
NO_RETRY = RetryPolicy(max_attempts=1)


def unavailable(status=503):
    return httpx.HTTPStatusError(
        "offline fake", request=httpx.Request("POST", "https://invalid.test"),
        response=httpx.Response(status),
    )


def with_usage(response, input_tokens, output_tokens, total_tokens):
    return {
        "parsed": response,
        "raw": SimpleNamespace(usage_metadata={
            "input_tokens": input_tokens, "output_tokens": output_tokens,
            "total_tokens": total_tokens,
        }),
    }


class Chat:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.prompts = []

    def with_structured_output(self, schema, include_raw=True):
        return self

    def invoke(self, prompt):
        self.prompts.append(prompt)
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


def stages(summary_chat, classifier_chat, *, retry_policy=NO_RETRY):
    classifier = CVEClassifierNode(classifier_chat, TEST_TAXONOMY, max_input_tokens=12000, retry_policy=NO_RETRY)
    summarizer = CVEAwareSummarizerNode(
        summary_chat, {}, max_output_tokens=100, classification_cost=classifier.estimated_cost,
        retry_policy=retry_policy,
    )
    return summarizer, classifier


def case_pipeline(summarizer, classifier, chunks):
    def gather(state):
        return {**EVIDENCE, **state, "nvd_filtered_chunks": chunks}
    return RunnableLambda(gather) | summarizer | formatter | classifier


def read_artifact(folder, pattern="*.json"):
    return json.loads(next(Path(folder).glob(pattern)).read_text())


class ChatBudgetTests(unittest.TestCase):
    def test_toml_and_cli_precedence_in_both_modes(self):
        with TemporaryDirectory() as folder:
            config_path = Path(folder) / "config.toml"
            template = VALID_CONFIG.replace("logs/test-run", folder)
            config_path.write_text(template)
            self.assertIsNone(load_runtime_config(config_path).budgets.max_chat_tokens_per_cve)
            for invalid in ("0", "-1", '1.5', '"100"', "true"):
                with self.subTest(invalid=invalid):
                    config_path.write_text(template + f"\n[budgets]\nmax_chat_tokens_per_cve = {invalid}\n")
                    with self.assertRaises(RuntimeConfigurationError):
                        load_runtime_config(config_path)
            configured = template + "\n[budgets]\nmax_chat_tokens_per_cve = 40000\n"
            hybrid = configured.replace("fixtures/flat/", "fixtures/hybrid/")
            config_path.write_text(hybrid)
            cve = "CVE-2021-27103"
            def predict(state):
                return {**state, "cve_labels": ["SSRF"]}
            with (
                patch.object(runner, "validate_runtime_config", side_effect=lambda: load_runtime_config(config_path)),
                patch.object(runner, "build_pipeline", return_value=(RunnableLambda(predict), ["predict"])) as build,
            ):
                self.assertEqual(runner.cli([cve]), 0)
                for limit in (50000, 100000, 200000):
                    self.assertEqual(runner.cli(["--benchmark", "--max-chat-tokens-per-cve", str(limit), cve]), 0)
                    self.assertEqual(build.call_args.args[0].budgets.max_chat_tokens_per_cve, limit)
                for invalid in ("0", "-1", "1.5"):
                    with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            runner.cli(["--max-chat-tokens-per-cve", invalid, cve])
            self.assertEqual(config_path.read_text(), hybrid)
            logs = [json.loads(p.read_text()) for p in Path(folder).glob("*.json")]
            self.assertEqual(len(logs), 4)
            self.assertEqual(len({log["pipeline_metadata"]["run_id"] for log in logs}), 4)
            self.assertEqual(len({log["pipeline_metadata"]["configuration_fingerprint"] for log in logs}), 4)
            self.assertEqual(
                sorted(log["pipeline_metadata"]["max_chat_tokens_per_cve"] for log in logs),
                [40000, 50000, 100000, 200000],
            )
            self.assertTrue(all(log["cves"][cve]["status"] == "success" for log in logs))

    def test_exact_minimum_and_per_cve_reset(self):
        for limit in (11999, 12000):
            with self.subTest(limit=limit), TemporaryDirectory() as folder:
                summaries, labels = Chat(), Chat(SUCCESS, SUCCESS)
                summarizer, classifier = stages(summaries, labels)
                classifier.max_output_tokens += 12000 - classifier.estimated_cost(
                    formatter({**EVIDENCE, "summaries": {}})
                )
                config = make_runtime_config(folder)
                config = replace(config, budgets=replace(config.budgets, max_chat_tokens_per_cve=limit))
                pipeline = case_pipeline(summarizer, classifier, {})
                runner.run_classification(pipeline, ["gather", "summarize", "format", "classify"],
                                          config, TEST_TAXONOMY, [CVE, OTHER])
                for entry in read_artifact(folder)["cves"].values():
                    self.assertEqual(entry["chat_budget"]["minimum_classification_tokens"], 12000)
                    self.assertEqual(entry["chat_budget"]["omitted_reference_count"], 0)
                    if limit == 11999:
                        self.assertEqual(entry["status"], "error")
                        self.assertEqual(entry["error"]["required_tokens"], 12000)
                        self.assertEqual(entry["error"]["available_tokens"], 11999)
                        self.assertEqual(entry["request_audit"], [])
                        self.assertNotIn("recovery_audit", entry)
                    else:
                        self.assertEqual(entry["status"], "success")
                        self.assertEqual(entry["chat_budget"]["operational_tokens"], 12000)
                self.assertEqual(len(labels.prompts), 0 if limit == 11999 else 2)
                self.assertEqual(summaries.prompts, [])

    def test_hybrid_reservation_includes_context_and_output_for_each_group(self):
        taxonomy = load_taxonomy(Path("fixtures/hybrid/taxonomy.json"))
        self.assertEqual(len(taxonomy.labels), 84)
        state = formatter({**EVIDENCE, "summaries": {"ref": "Extra evidence"}})
        for group_limit in (30000, 2500):
            with self.subTest(group_limit=group_limit):
                model = Chat()
                classifier = CVEClassifierNode(model, taxonomy, max_input_tokens=group_limit)
                groups = classifier._groups(CVE, state["rag"])
                self.assertEqual(len(groups) == 1, group_limit == 30000)
                prompts = [classifier._get_prompt(CVE, state["rag"], group) for group in groups]
                self.assertTrue(all(state["rag"] in prompt for prompt in prompts))
                self.assertEqual([label for group in groups for label in group], list(taxonomy.labels))
                self.assertEqual(classifier.estimated_cost(state), sum(
                    estimated_structured_input_tokens(prompt, classifier._schema(group))
                    + classifier.max_output_tokens
                    for prompt, group in zip(prompts, groups)
                ))
                self.assertEqual(model.prompts, [])

    def test_summarizes_two_sources_and_scores_degraded_once(self):
        response = with_usage(SUMMARY, 30, 20, 50)
        summaries, labels = Chat(response, response), Chat(SUCCESS)
        summarizer, classifier = stages(summaries, labels)
        chunks = {f"ref-{i}": ["same amount of text"] for i in range(1, 4)}
        prompt = summarizer._get_prompt("same amount of text", CVE, "NVD evidence\n\nCWE evidence")
        summary_call = estimated_structured_input_tokens(prompt, summarizer.json_schema) + 100
        projected = classifier.estimated_cost(formatter({
            **EVIDENCE, "summaries": {"ref-1": SUMMARY["summary"], "ref-2": "x" * 250},
        }))
        with TemporaryDirectory() as folder:
            config = make_runtime_config(folder)
            config = replace(config, budgets=replace(config.budgets, max_chat_tokens_per_cve=50 + summary_call + projected))
            runner.run_evaluation(case_pipeline(summarizer, classifier, chunks),
                                  ["gather", "summarize", "format", "classify"], config, TEST_TAXONOMY,
                                  make_benchmark({CVE: ["XSS"]}))
            log = read_artifact(folder)
        entry = log["cves"][CVE]
        self.assertEqual(entry["status"], "degraded")
        self.assertEqual(len(summaries.prompts), 2)
        self.assertEqual(list(entry["summaries"]), ["ref-1", "ref-2"])
        self.assertIn("[REF_2]", labels.prompts[0])
        self.assertNotIn("[REF_3]", labels.prompts[0])
        self.assertEqual(entry["chat_budget"]["omitted_reference_count"], 1)
        omission, = entry["chat_budget"]["omitted_references"]
        self.assertEqual(omission["source"], "ref-3")
        self.assertGreater(omission["required_tokens"], omission["available_tokens"])
        self.assertEqual(log["aggregated_scores"]["scored"], 1)
        self.assertEqual(log["aggregated_scores"]["accuracy"], 1.0)

    def test_unlimited_chat_and_embedding_audit_with_overrun_and_estimate(self):
        caps = BudgetCaps(20, 100)
        for limit in (None, 40000):
            context = ExecutionContext.create(CVE, caps, RunBudget.create(caps), max_chat_tokens=limit)
            with self.subTest(limit=limit), bind_execution_context(context):
                execute_with_retry(lambda: None, policy=NO_RETRY, estimated_input_tokens=12_000_000)
                execute_with_retry(lambda: None, policy=NO_RETRY, chat_reserve=0,
                                   estimated_input_tokens=2000, usage=lambda _: (50, 50, 100))
                execute_with_retry(lambda: None, policy=NO_RETRY, chat_reserve=0,
                                   estimated_input_tokens=3000)
                later = 12_000_000 if limit is None else 40_000
                execute_with_retry(lambda: None, policy=NO_RETRY, chat_reserve=0,
                                   estimated_input_tokens=4000, usage=lambda _: (later, 0, later))
                self.assertEqual(context.chat_budget.used, later + 3100)
                self.assertEqual(context.aggregate()["total_tokens"], 12_000_000 + later + 3100)
                self.assertEqual([record["token_usage_source"] for record in context.records],
                                 ["estimate", "provider", "estimate", "provider"])
                if limit is not None:
                    with self.assertRaises(ChatBudgetExceeded):
                        execute_with_retry(self.fail, policy=NO_RETRY, chat_reserve=0,
                                           estimated_input_tokens=1)

    def test_transient_failure_allows_retry_within_one_attempt_budget(self):
        for error in (unavailable(503), TimeoutError()):
            with self.subTest(error=type(error).__name__):
                caps = BudgetCaps(2, 60)
                context = ExecutionContext.create(CVE, caps, RunBudget.create(caps), max_chat_tokens=25000)
                model = Chat(error, SUCCESS)
                with bind_execution_context(context):
                    execute_with_retry(lambda: model.invoke("prompt"), estimated_input_tokens=17274,
                                       chat_reserve=0, policy=RetryPolicy(max_attempts=2),
                                       sleep=lambda _: None)
                self.assertEqual(context.chat_budget.used, 17274)
                self.assertEqual(context.chat_budget.excluded, 17274)
                self.assertEqual(context.aggregate()["total_tokens"], 34548)
                self.assertEqual(context.cve_counter.requests, 2)

    def test_quota_error_releases_budget_before_key_rotation(self):
        model = Chat(unavailable(429), SUMMARY)
        labels = Chat(SUCCESS)
        keys = GeminiKeys(("first", "second"))
        summarizer, classifier = stages(model, labels, retry_policy=RetryPolicy(
            max_attempts=1, initial_backoff_seconds=0, gemini_keys=keys,
        ))
        state = {**EVIDENCE, "nvd_filtered_chunks": {"ref": ["text"]}}
        prompt = summarizer._get_prompt("text", CVE, "NVD evidence\n\nCWE evidence")
        limit = (estimated_structured_input_tokens(prompt, summarizer.json_schema)
                 + summarizer.max_output_tokens + classifier.estimated_cost(
                     formatter({**state, "summaries": {"ref": "x" * 250}})
                 ))
        caps = BudgetCaps(10, 100)
        context = ExecutionContext.create(CVE, caps, RunBudget.create(caps), max_chat_tokens=limit)
        with bind_execution_context(context):
            result = classifier(formatter(summarizer(state)))
        self.assertEqual(len(model.prompts), 2)
        self.assertEqual(keys.current(), "second")
        self.assertEqual(result["cve_labels"], ["XSS"])
        self.assertEqual(context.chat_budget.snapshot()["omitted_reference_count"], 0)
        self.assertEqual([r["status"] for r in context.records], ["retrying", "success", "success"])
        failed = context.records[0]
        self.assertEqual(failed["excluded_chat_tokens"], failed["total_tokens"])
        self.assertEqual(context.chat_budget.used, context.aggregate()["total_tokens"] - failed["total_tokens"])

    def test_summary_repair_is_budgeted_and_audited(self):
        for can_repair in (False, True):
            with self.subTest(can_repair=can_repair):
                model = Chat({"is_cve_related": True}, SUMMARY)
                labels = Chat(SUCCESS)
                summarizer, classifier = stages(model, labels)
                state = {**EVIDENCE, "nvd_filtered_chunks": {"ref": ["text"]}}
                prompt = summarizer._get_prompt("text", CVE, "NVD evidence\n\nCWE evidence")
                summary_cost = (estimated_structured_input_tokens(prompt, summarizer.json_schema)
                                + summarizer.max_output_tokens)
                projected = classifier.estimated_cost(formatter({**state, "summaries": {"ref": "x" * 250}}))
                limit = summary_cost + projected + (2000 if can_repair else 0)
                caps = BudgetCaps(10, 100)
                context = ExecutionContext.create(CVE, caps, RunBudget.create(caps), max_chat_tokens=limit)
                with bind_execution_context(context):
                    result = classifier(formatter(summarizer(state)))
                self.assertEqual(len(model.prompts), 2 if can_repair else 1)
                self.assertEqual(context.records[0]["status"], "invalid_output")
                self.assertEqual(context.aggregate()["repairs"], int(can_repair))
                self.assertEqual(bool(result["summaries"]), can_repair)
                self.assertEqual(result["cve_labels"], ["XSS"])

    def test_unset_limit_never_estimates_the_classification_reserve(self):
        model = Chat()
        labels = Chat(SUCCESS)
        summarizer, classifier = stages(model, labels)
        caps = BudgetCaps(10, 100)
        context = ExecutionContext.create(CVE, caps, RunBudget.create(caps))
        with (
            bind_execution_context(context),
            patch.object(summarizer, "classification_cost") as estimate,
            patch.object(classifier, "_group_costs") as group_costs,
        ):
            classifier(formatter(summarizer(EVIDENCE)))
        estimate.assert_not_called()
        group_costs.assert_not_called()
        self.assertIsNone(context.chat_budget.minimum_classification)
        self.assertIsNone(context.chat_budget.final_classification)

    def test_recovery_does_not_refund_technical_failure_twice(self):
        for fail_again in (False, True):
            with self.subTest(fail_again=fail_again), TemporaryDirectory() as folder:
                def summarize(state):
                    execute_with_retry(lambda: None, policy=NO_RETRY, estimated_input_tokens=4000, chat_reserve=0)
                    return state
                starts = []
                def classify(state):
                    context = current_execution_context()
                    starts.append((context.chat_budget.used, context.aggregate()["total_tokens"]))
                    execute_with_retry(lambda: None, policy=NO_RETRY, estimated_input_tokens=3000, chat_reserve=0)
                    def group():
                        if len(starts) == 1 or fail_again:
                            raise unavailable()
                    execute_with_retry(group, policy=NO_RETRY, estimated_input_tokens=2000, chat_reserve=0)
                    return {**state, "cve_labels": ["XSS"]}

                config = make_runtime_config(folder)
                config = replace(config, budgets=replace(config.budgets, max_chat_tokens_per_cve=12000))
                checkpoints = []
                write = runner._write_log
                def checkpoint(path, log):
                    write(path, log)
                    checkpoints.append(json.loads(path.read_text())["cves"][CVE])

                with patch.object(runner, "_write_log", side_effect=checkpoint):
                    runner.run_classification(RunnableLambda(summarize) | RunnableLambda(classify),
                                              ["summarize", "classify"], config, TEST_TAXONOMY, [CVE])
                self.assertEqual(starts, [(4000, 4000), (7000, 9000)])
                first, final = checkpoints[:2]
                self.assertEqual(first["status"], "pending")
                self.assertEqual(first["chat_budget"]["pending_attempt"], 3)
                self.assertEqual(final["recovery_audit"]["technical_failure_excluded_tokens"], 2000)
                self.assertEqual(first["chat_budget"]["operational_tokens"], 7000)
                self.assertEqual(final["chat_budget"]["operational_tokens"], 10000 if fail_again else 12000)
                self.assertEqual(final["chat_budget"]["audit_tokens"], 14000)
                self.assertEqual(final["request_audit_summary"]["total_tokens"], 14000)
                self.assertEqual(final["status"], "error" if fail_again else "success")
