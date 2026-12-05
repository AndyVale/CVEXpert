"""Offline Gemini transport and runner recovery tests."""
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx
from langchain_core.runnables import RunnableLambda

import CVE_expert_seq as runner
from Definitions.config import RuntimeConfigurationError, load_runtime_config
from Graph.audit import BudgetCaps, ExecutionContext, RunBudget
from Graph.resilience import GeminiKeys, RetryPolicy, execute_with_retry
from test_config import VALID_CONFIG
from test_linear_pipeline import TEST_TAXONOMY, make_runtime_config, make_benchmark


class RecoveryTests(unittest.TestCase):
    def test_key_list_validation_and_redaction(self):
        template = VALID_CONFIG.replace('"classifier-model"', '"gemini-test"').replace(
            '"summarizer-model"', '"gemini-test"')
        with TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            def configure(line):
                path.write_text(template.replace('api_key = "chat-secret-value"', line))
                return load_runtime_config(path)
            a = configure('api_keys = ["secret-first", "secret-second"]')
            b = configure('api_keys = ["another-secret"]')
            self.assertNotIn("secret-second", repr(a))
            self.assertEqual(runner._safe_configuration_fingerprint(a),
                             runner._safe_configuration_fingerprint(b))
            for invalid in ('api_keys = []', 'api_keys = [""]',
                            'api_keys = ["a"]\napi_key = "b"'):
                with self.assertRaises(RuntimeConfigurationError):
                    configure(invalid)

    def test_process_chat_keys_override_toml_and_keep_embedding_credentials(self):
        template = VALID_CONFIG.replace('"classifier-model"', '"gemini-test"').replace(
            '"summarizer-model"', '"gemini-test"')
        with TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(template)
            with patch.dict("os.environ", {"API_KEYS": " env-first, env-second, env-first "}, clear=True):
                settings = load_runtime_config(path)
            self.assertEqual(settings.chat.api_key, "env-first")
            self.assertEqual(settings.chat.api_keys, ("env-second",))
            self.assertEqual(settings.embedding.api_key, "embedding-secret-value")
            self.assertNotIn("env-first", repr(settings))
            self.assertNotIn("env-second", repr(settings))
            self.assertEqual(path.read_text(), template)
            with patch.dict("os.environ", {}, clear=True):
                file_settings = load_runtime_config(path)
            self.assertEqual(file_settings.chat.api_key, "chat-secret-value")
            self.assertEqual(runner._safe_configuration_fingerprint(settings),
                             runner._safe_configuration_fingerprint(file_settings))

            path.write_text(template.replace('api_key = "chat-secret-value"\n', ""))
            with patch.dict("os.environ", {"API_KEYS": "env-only"}, clear=True):
                self.assertEqual(load_runtime_config(path).chat.api_key, "env-only")
            for invalid in ("", " ", "env-first,,env-second"):
                with self.subTest(invalid=invalid), patch.dict("os.environ", {"API_KEYS": invalid}, clear=True):
                    with self.assertRaisesRegex(RuntimeConfigurationError, "API_KEYS must contain non-empty keys"):
                        load_runtime_config(path)
            path.write_text(VALID_CONFIG)
            with patch.dict("os.environ", {"API_KEYS": "env-only"}, clear=True):
                with self.assertRaisesRegex(RuntimeConfigurationError, "API_KEYS requires Gemini"):
                    load_runtime_config(path)

    def test_real_built_chat_clients_share_rotation(self):
        for status, body, expected in (
            (429, {}, ["first", "second", "second"]),
            (401, {}, ["first", "second", "second"]),
            (400, {"reason": "API_KEY_INVALID"}, ["first", "second", "second"]),
            (503, {}, ["first", "first", "first"]),
        ):
            with self.subTest(status=status):
                observed = []
                def respond(request):
                    observed.append(request.headers["authorization"].split()[-1])
                    if len(observed) == 1:
                        return httpx.Response(status, json={"error": body})
                    return httpx.Response(200, json={
                        "id": "test", "model": "gemini-test", "object": "chat.completion",
                        "choices": [{"index": 0, "finish_reason": "stop",
                                     "message": {"role": "assistant", "content": "ok"}}],
                    })
                config = make_runtime_config("logs")
                chat = replace(config.chat, classifier_model="gemini-test",
                               summarizer_model="gemini-test", api_key="first",
                               api_keys=("second",), request_delay_seconds=0)
                with httpx.Client(transport=httpx.MockTransport(respond)) as client:
                    with patch.object(runner, "DefaultHttpxClient", return_value=client):
                        pipeline, _ = runner.build_pipeline(replace(config, chat=chat), TEST_TAXONOMY)
                    for index in (4, 6):
                        stage = pipeline.steps[index].func
                        execute_with_retry(lambda: stage.model.invoke("test"),
                                           policy=stage.retry_policy, sleep=lambda _: None)
                self.assertEqual(observed, expected)

    def test_recovery_reuses_stage_input_and_scores_once(self):
        first, second = "CVE-2024-0001", "CVE-2024-0002"
        evidence_calls, predictions, checkpoints = [], [], []
        def gather(state):
            evidence_calls.append(state["cve_id"])
            return {**state, "rag": "saved evidence"}
        def classify(state):
            self.assertEqual(state["rag"], "saved evidence")
            def attempt():
                predictions.append(state["cve_id"])
                if len(predictions) == 1:
                    raise httpx.HTTPStatusError("unavailable", request=httpx.Request("POST", "https://test"),
                                                response=httpx.Response(503))
                return {**state, "cve_labels": ["XSS"]}
            return execute_with_retry(attempt, policy=RetryPolicy(max_attempts=1))
        write = runner._write_log
        def checkpoint(path, log):
            write(path, log)
            checkpoints.append(json.loads(path.read_text()))
        with TemporaryDirectory() as folder, patch.object(runner, "_write_log", checkpoint):
            runner.run_evaluation(RunnableLambda(gather) | RunnableLambda(classify),
                                  ["gather", "classify"], make_runtime_config(folder), TEST_TAXONOMY,
                                  make_benchmark({first: ["XSS"], second: ["XSS"]}))
        self.assertEqual(checkpoints[0]["cves"][first]["status"], "pending")
        self.assertEqual(evidence_calls, [first, second])
        self.assertEqual(predictions, [first, second, first])
        final = checkpoints[-1]
        self.assertEqual(final["aggregated_scores"]["accuracy"], 1.0)
        self.assertEqual(final["aggregated_scores"]["scored"], 2)
        self.assertEqual(final["budget_usage"]["requests"], 3)
        self.assertEqual(final["request_audit_summary"]["requests"], 3)
        entry = final["cves"][first]
        self.assertEqual(entry["status"], "success")
        self.assertEqual([r["status"] for r in entry["request_audit"]], ["error", "success"])
        self.assertNotIn("error_message", entry)

    def test_exhausted_credentials_are_bounded(self):
        keys = GeminiKeys(("first", "second", "third"))
        calls = []
        def denied():
            calls.append(keys.current())
            raise httpx.HTTPStatusError("rejected", request=httpx.Request("POST", "https://test"),
                                        response=httpx.Response(401))
        with self.assertRaises(httpx.HTTPStatusError):
            execute_with_retry(denied, policy=RetryPolicy(max_attempts=1, gemini_keys=keys),
                               sleep=lambda _: None)
        self.assertEqual(calls, ["first", "second", "third"])

    def test_only_case_timer_pauses(self):
        now = [0]
        caps = BudgetCaps(10, 100)
        run = RunBudget.create(caps, clock=lambda: now[0])
        ctx = ExecutionContext.create("case", caps, run, clock=lambda: now[0])
        ctx.authorize_request(3)
        now[0] = 5
        ctx.cve_counter.pause()
        now[0] = 85
        ctx.cve_counter.resume()
        self.assertEqual(ctx.cve_counter.remaining_seconds(), 95)
        self.assertEqual(run.counter.remaining_seconds(), 15)
        self.assertEqual(ctx.cve_counter.tokens, 3)
