import tempfile
import tomllib
import unittest
from pathlib import Path

from Definitions import config


VALID_CONFIG = """
[chat]
base_url = "https://chat.example.test/v1/openai/"
api_key = "chat-secret-value"
classifier_model = "classifier-model"
classifier_temperature = 0.0
summarizer_model = "summarizer-model"
summarizer_temperature = 0.0
request_delay_seconds = 4.2

[embedding]
base_url = "https://embedding.example.test/v1"
api_key = "embedding-secret-value"
model = "embedding-model"
check_embedding_ctx_length = false
request_delay_seconds = 0.7

[nvd]
base_url = "https://nvd.example.test/cves/2.0"
timeout_seconds = 12.5
request_delay_seconds = 6.1

[references]
max_pages = 7

[semantic_chunker]
breakpoint_threshold_type = "percentile"
breakpoint_threshold_amount = 25.0

[cosine_filter]
query = "CVE-specific relevance query"
threshold = 0.6

[fixtures]
taxonomy_file = "fixtures/flat/taxonomy.json"
expected_classification_file = "fixtures/flat/expected-classification.json"

[classification]
max_input_tokens = 12000

[evaluation]
log_directory = "logs/test-run"
run_number = 3
"""


class RuntimeConfigurationTests(unittest.TestCase):
    def _write_config(self, directory: str, content: str = VALID_CONFIG) -> Path:
        path = Path(directory) / "config.toml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_loads_settings_and_preserves_full_urls(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir)
            settings = config.load_runtime_config(path)

        self.assertEqual(
            settings.chat.base_url,
            "https://chat.example.test/v1/openai/",
        )
        self.assertEqual(settings.chat.api_key, "chat-secret-value")
        self.assertEqual(settings.embedding.api_key, "embedding-secret-value")
        self.assertEqual(settings.chat.classifier_model, "classifier-model")
        self.assertEqual(settings.chat.request_delay_seconds, 4.2)
        self.assertEqual(settings.embedding.model, "embedding-model")
        self.assertEqual(settings.embedding.request_delay_seconds, 0.7)
        self.assertFalse(settings.embedding.check_embedding_ctx_length)
        self.assertEqual(settings.nvd.timeout_seconds, 12.5)
        self.assertEqual(settings.nvd.request_delay_seconds, 6.1)
        self.assertEqual(settings.references.max_pages, 7)
        self.assertEqual(settings.evaluation.run_number, 3)
        self.assertEqual(settings.classification.max_input_tokens, 12000)
        self.assertEqual(settings.embedding.max_attempts, 3)
        self.assertEqual(settings.chat.read_timeout_seconds, 60.0)
        self.assertEqual(settings.nvd.connect_timeout_seconds, 5.0)
        self.assertEqual(settings.references.max_bytes_per_reference, 5 * 1024 * 1024)
        self.assertEqual(settings.semantic_chunker.max_chunks_per_cve, 1024)
        self.assertEqual(settings.summarization.max_output_tokens, 768)
        self.assertEqual(settings.classification.structured_repair_attempts, 1)
        self.assertEqual(settings.resilience.max_retry_after_seconds, 30.0)
        self.assertEqual(settings.budgets.max_requests_per_cve, 100)
        self.assertEqual(
            settings.fixtures.resolved_taxonomy_file(),
            config.REPOSITORY_ROOT / "fixtures/flat/taxonomy.json",
        )

    def test_expected_classification_path_is_optional(self):
        without_cases = VALID_CONFIG.replace(
            'expected_classification_file = "fixtures/flat/expected-classification.json"\n',
            "",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            settings = config.load_runtime_config(self._write_config(temp_dir, without_cases))
        self.assertIsNone(settings.fixtures.resolved_expected_classification_file())

    def test_chat_temperatures_can_be_omitted_independently(self):
        for omitted in ("classifier", "summarizer"):
            with self.subTest(omitted=omitted), tempfile.TemporaryDirectory() as temp_dir:
                content = VALID_CONFIG.replace(f"{omitted}_temperature = 0.0\n", "")
                settings = config.load_runtime_config(self._write_config(temp_dir, content))
                self.assertIsNone(getattr(settings.chat, f"{omitted}_temperature"))
                retained = "summarizer" if omitted == "classifier" else "classifier"
                self.assertEqual(getattr(settings.chat, f"{retained}_temperature"), 0.0)

    def test_explicit_chat_temperatures_remain_validated(self):
        for stage in ("classifier", "summarizer"):
            for value in ("true", '"default"', "-0.1"):
                with self.subTest(stage=stage, value=value), tempfile.TemporaryDirectory() as temp_dir:
                    content = VALID_CONFIG.replace(f"{stage}_temperature = 0.0", f"{stage}_temperature = {value}")
                    with self.assertRaises(config.RuntimeConfigurationError):
                        config.load_runtime_config(self._write_config(temp_dir, content))

    def test_classifier_budget_must_be_positive_integer(self):
        for invalid in ("0", "-1", "true", "12.5"):
            with self.subTest(invalid=invalid):
                content = VALID_CONFIG.replace("max_input_tokens = 12000", f"max_input_tokens = {invalid}")
                with tempfile.TemporaryDirectory() as temp_dir:
                    path = self._write_config(temp_dir, content)
                    with self.assertRaisesRegex(
                        config.RuntimeConfigurationError,
                        r"\[classification\]\.max_input_tokens",
                    ):
                        config.load_runtime_config(path)

    def test_api_keys_are_hidden_from_configuration_repr(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir)
            settings = config.load_runtime_config(path)

        self.assertNotIn("chat-secret-value", repr(settings))
        self.assertNotIn("embedding-secret-value", repr(settings))

    def test_empty_api_key_is_rejected(self):
        invalid_config = VALID_CONFIG.replace(
            'api_key = "chat-secret-value"',
            'api_key = ""',
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                r"\[chat\]\.api_key must be a non-empty string",
            ):
                config.load_runtime_config(path)

    def test_unknown_setting_is_rejected_instead_of_silently_ignored(self):
        invalid_config = VALID_CONFIG.replace(
            'run_number = 3',
            'run_number = 3\nunsupported_option = true',
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                "unsupported_option",
            ):
                config.load_runtime_config(path)

    def test_negative_request_delay_is_rejected(self):
        invalid_config = VALID_CONFIG.replace(
            "request_delay_seconds = 0.7",
            "request_delay_seconds = -0.1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                r"\[embedding\]\.request_delay_seconds",
            ):
                config.load_runtime_config(path)

    def test_negative_nvd_request_delay_is_rejected(self):
        invalid_config = VALID_CONFIG.replace(
            "request_delay_seconds = 6.1",
            "request_delay_seconds = -0.1",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                r"\[nvd\]\.request_delay_seconds",
            ):
                config.load_runtime_config(path)

    def test_embedding_length_check_must_be_boolean(self):
        invalid_config = VALID_CONFIG.replace(
            "check_embedding_ctx_length = false",
            'check_embedding_ctx_length = "false"',
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                r"\[embedding\]\.check_embedding_ctx_length must be a boolean",
            ):
                config.load_runtime_config(path)

    def test_invalid_endpoint_url_is_rejected(self):
        invalid_config = VALID_CONFIG.replace(
            'base_url = "https://chat.example.test/v1/openai/"',
            'base_url = "chat.example.test:8000"',
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = self._write_config(temp_dir, invalid_config)
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                "complete http:// or https:// URL",
            ):
                config.load_runtime_config(path)

    def test_missing_config_points_to_the_tracked_template(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_path = Path(temp_dir) / "config.toml"
            with self.assertRaisesRegex(
                config.RuntimeConfigurationError,
                "config.example.toml",
            ):
                config.load_runtime_config(missing_path)

    def test_tracked_example_is_valid_toml_with_placeholder_keys(self):
        with config.CONFIG_EXAMPLE_PATH.open("rb") as example_file:
            example = tomllib.load(example_file)

        self.assertEqual(
            example["chat"]["api_key"],
            "replace-with-chat-api-key",
        )
        self.assertEqual(
            example["embedding"]["api_key"],
            "replace-with-embedding-api-key",
        )
        self.assertEqual(example["chat"]["request_delay_seconds"], 0.0)
        self.assertEqual(example["embedding"]["request_delay_seconds"], 0.0)
        self.assertEqual(example["nvd"]["request_delay_seconds"], 6.1)
        self.assertFalse(example["embedding"]["check_embedding_ctx_length"])
        self.assertEqual(example["fixtures"]["taxonomy_file"], "fixtures/hybrid/taxonomy.json")
        self.assertEqual(example["classification"]["max_input_tokens"], 12000)
        self.assertEqual(example["budgets"]["max_requests_per_cve"], 100)
        self.assertEqual(example["references"]["max_redirects"], 5)
        self.assertEqual(example["summarization"]["max_output_tokens"], 768)

    def test_default_config_path_is_anchored_to_repository_root(self):
        expected_root = Path(config.__file__).resolve().parents[2]

        self.assertEqual(config.REPOSITORY_ROOT, expected_root)
        self.assertEqual(config.CONFIG_PATH, expected_root / "config.toml")


if __name__ == "__main__":
    unittest.main()
