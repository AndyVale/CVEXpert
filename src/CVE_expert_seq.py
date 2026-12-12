"""
Linear workflow to classify CVEs against list of labels.
"""

import argparse
from itertools import chain
from dataclasses import asdict, dataclass, field, replace
import hashlib
from importlib import metadata as importlib_metadata
import os
import json
import re
import subprocess
import tempfile
import time
import tomllib
import requests
import httpx
import anthropic
from datetime import datetime, timezone
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from uuid import uuid4

from langchain.chat_models import init_chat_model
import langchain_core.runnables as lcr
from langchain_openai import OpenAIEmbeddings
from openai import DefaultHttpxClient

from Definitions.config import (
    CONFIG_PATH,
    REPOSITORY_ROOT,
    RuntimeConfig,
    validate_chat_token_limit,
    validate_runtime_config,
)
from Definitions.fixtures import (
    Benchmark,
    BenchmarkCase,
    FixtureError,
    Taxonomy,
    load_benchmark,
    load_taxonomy,
    normalize_cve_id,
)

from Graph.Nodes.nvd import nvd_caller
from Graph.Nodes.scrapers import extract_md_trafilatura
from Graph.Nodes.chunkers import SemanticChunkerNode
from Graph.Nodes.filters import CosineFilterNode
from Graph.Nodes.summarizers import (
    CVEAwareSummarizerNode,
    SUMMARIZER_PROMPT_VERSION,
    SUMMARIZER_SCHEMA_VERSION,
)
from Graph.Nodes.evaluators import compute_grouped_scores, compute_individual_scores
from Graph.Nodes.formatters import formatter
from Graph.Nodes.classifiers import (
    CLASSIFIER_PROMPT_VERSION,
    CLASSIFIER_SCHEMA_VERSION,
    CVEClassifierNode,
)
from Graph.errors import PipelineStageError
from Graph.audit import (
    BudgetCaps,
    BudgetExceeded,
    ChatBudgetExceeded,
    ExecutionContext,
    RunBudget,
    aggregate_request_records,
    bind_execution_context,
)
from Graph.model_requests import RepositoryRetryEmbeddings
from Graph.request_pacing import MinimumIntervalPacer
from Graph.resilience import GeminiKeys, RetryPolicy, classify_error, credential_failure
from Graph.reporting import (
    configure_console,
    get_logger,
    render_benchmark_results,
    render_runtime_config,
    report_error,
)



LOGGER = get_logger("runner")


def _serialize_pipeline_error(error, cve_id):
    if isinstance(error, PipelineStageError):
        return error.to_dict(), str(error)
    if isinstance(error, BudgetExceeded):
        details = {
            "stage": "budget",
            "cve_id": cve_id,
            "error_type": type(error).__name__,
            "message": f"{error.scope} {error.budget} budget exhausted",
        }
        return details, (
            f"budget stage failed for {cve_id}: {details['message']} "
            f"({details['error_type']})"
        )

    details = {
        "stage": "pipeline",
        "cve_id": cve_id,
        "error_type": type(error).__name__,
        "message": "Unexpected pipeline failure",
    }
    safe_message = (
        f"pipeline stage failed for {cve_id}: "
        f"Unexpected pipeline failure ({details['error_type']})"
    )
    return details, safe_message


def _partial_stage_counts(state: dict) -> dict[str, int]:
    """Return small, content-free counts that are safe to retain after failure."""

    def mapping_count(name: str) -> int:
        value = state.get(name)
        return len(value) if isinstance(value, dict) else 0

    def item_count(name: str) -> int:
        value = state.get(name)
        if not isinstance(value, dict):
            return 0
        return sum(len(items) for items in value.values() if isinstance(items, list))

    return {
        "reference_urls": len(state.get("nvd_url_references", []))
        if isinstance(state.get("nvd_url_references"), list)
        else 0,
        "extracted_pages": mapping_count("nvd_references_pages"),
        "semantic_chunks": item_count("nvd_references_chunks"),
        "filtered_chunks": item_count("nvd_filtered_chunks"),
        "summaries": mapping_count("summaries"),
    }


def _budget_error_from(error: BaseException) -> BudgetExceeded | None:
    candidate = error.original_error if isinstance(error, PipelineStageError) else error
    return candidate if isinstance(candidate, BudgetExceeded) else None


def _attach_request_audit(entry: dict, context: ExecutionContext) -> None:
    entry["request_audit"] = list(context.records)
    entry["request_audit_summary"] = context.aggregate()
    entry["budget_usage"] = context.budget_snapshot()["cve"]
    entry["chat_budget"] = context.chat_budget.snapshot()

def _write_log(output_file: Path, log: dict) -> None:
    """Write a same-directory checkpoint and atomically replace the run artifact."""

    output_file.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_file.parent,
            prefix=f".{output_file.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(log, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, output_file)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_configuration_fingerprint(runtime_config: RuntimeConfig) -> str:
    def strip_secrets(value):
        if isinstance(value, dict):
            return {
                key: strip_secrets(item)
                for key, item in value.items()
                if key not in {"api_key", "api_keys"}
            }
        if isinstance(value, list):
            return [strip_secrets(item) for item in value]
        return value

    payload = json.dumps(
        strip_secrets(asdict(runtime_config)),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _git_metadata(repository_root: Path = REPOSITORY_ROOT) -> dict[str, str | bool | None]:
    try:
        revision = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=repository_root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        return {"revision": revision or None, "dirty": dirty}
    except (OSError, subprocess.SubprocessError):
        return {"revision": None, "dirty": None}


def _direct_dependency_versions(
    pyproject_path: Path = REPOSITORY_ROOT / "pyproject.toml",
) -> dict[str, str | None]:
    try:
        with pyproject_path.open("rb") as handle:
            dependencies = tomllib.load(handle)["project"]["dependencies"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        return {}

    versions: dict[str, str | None] = {}
    for declaration in dependencies:
        match = re.match(r"[A-Za-z0-9_.-]+", declaration)
        if match is None:
            continue
        name = match.group(0)
        try:
            versions[name] = importlib_metadata.version(name)
        except importlib_metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def _new_artifact_identity(prefix: str, output_directory: Path) -> tuple[str, str, Path]:
    """Return UUID/timestamp/path while never selecting an existing artifact."""

    while True:
        run_uuid = uuid4()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output_file = output_directory / f"{prefix}_{stamp}_{run_uuid.hex[:8]}.json"
        if not output_file.exists():
            return str(run_uuid), _utc_timestamp(), output_file


@dataclass
class CaseProgress:
    state: dict
    context: ExecutionContext
    next_stage: int = 0
    timings: list[dict] = field(default_factory=list)

    def invoke(self, pipeline, names: list[str]) -> dict:
        if not isinstance(pipeline, lcr.RunnableSequence):
            return pipeline.invoke(self.state)
        while self.next_stage < len(pipeline.steps):
            index = self.next_stage
            started = time.monotonic()
            status = "error"
            try:
                self.state = pipeline.steps[index].invoke(self.state)
                status = "success"
            finally:
                self.timings.append({
                    "stage": names[index] if index < len(names) else pipeline.steps[index].get_name(), "status": status,
                    "seconds": round(time.monotonic() - started, 3),
                })
            self.next_stage += 1
        return self.state


def _run_cases(
    pipeline_instance,
    pipeline_names: list[str],
    runtime_config: RuntimeConfig,
    taxonomy: Taxonomy,
    cases: Sequence[BenchmarkCase | str],
    output_file: Path,
    *,
    benchmark: Benchmark | None = None,
    run_number: int | None = None,
    run_id: str,
    started_at: str,
):
    """Persist each result while isolating failures to individual CVEs."""

    run_folder = runtime_config.evaluation.resolved_log_directory()
    os.makedirs(run_folder, exist_ok=True)
    mode = "benchmark" if benchmark is not None else "classification"
    run_label = f"[Run {run_number}]" if benchmark is not None else "[Classification]"
    LOGGER.info("%s Starting. Log: %s", run_label, output_file)
    run_started_monotonic = time.monotonic()

    budgets = runtime_config.budgets
    metadata = {
        "run_id": run_id,
        "mode": mode,
        "started_at": started_at,
        "completed_at": None,
        "pipeline_structure": pipeline_names,
        "models": runtime_config.model_metadata,
        "include_nvd_cwe": runtime_config.nvd.include_cwe,
        "taxonomy_name": taxonomy.name,
        "taxonomy_file": str(taxonomy.source_path),
        "taxonomy_sha256": taxonomy.fingerprint,
        "labels_schema": taxonomy.descriptions,
        "prompt_versions": {
            "summarizer": SUMMARIZER_PROMPT_VERSION,
            "classifier": CLASSIFIER_PROMPT_VERSION,
        },
        "structured_output_schema_versions": {
            "summarizer": SUMMARIZER_SCHEMA_VERSION,
            "classifier": CLASSIFIER_SCHEMA_VERSION,
        },
        "source_code": _git_metadata(),
        "direct_dependency_versions": _direct_dependency_versions(),
        "configuration_fingerprint": _safe_configuration_fingerprint(runtime_config),
        "max_chat_tokens_per_cve": budgets.max_chat_tokens_per_cve,
    }
    if benchmark is not None:
        metadata["run_number"] = run_number
        metadata["expected_classification_file"] = str(benchmark.source_path)
    log = {"schema_version": 7, "pipeline_metadata": metadata, "cves": {}}
    if benchmark is not None:
        log["aggregated_scores"] = {}

    run_budget = RunBudget.create(
        BudgetCaps(
            budgets.max_requests_per_run,
            budgets.max_run_seconds,
        )
    )
    run_records: list[dict] = []
    run_exhaustion: BudgetExceeded | None = None

    pending_cases: list[BenchmarkCase | str] = []
    checkpoints: dict[str, CaseProgress] = {}
    for case in chain(cases, pending_cases):
        cve_id = case.cve_id if isinstance(case, BenchmarkCase) else case
        expected = list(case.labels) if isinstance(case, BenchmarkCase) else None
        case_metadata = (
            {
                "expected_labels": expected,
                "rationale": case.rationale,
                "sources": list(case.sources),
            }
            if isinstance(case, BenchmarkCase)
            else {}
        )
        LOGGER.info("%s Analyzing %s", run_label, cve_id)
        recovering = cve_id in checkpoints
        if recovering:
            progress = checkpoints.pop(cve_id)
            progress.context.resume_pending()
            chat_budget = progress.context.chat_budget
            recovery_audit = {
                **log["cves"][cve_id]["error"],
                "pending_attempt": chat_budget.pending_attempt,
                "technical_failure_excluded_tokens": chat_budget.excluded,
                "starting_operational_chat_tokens": chat_budget.used,
            }
        else:
            caps = BudgetCaps(
                budgets.max_requests_per_cve, budgets.max_cve_seconds
            )
            progress = CaseProgress(
                {"cve_id": cve_id},
                ExecutionContext.create(
                    cve_id, caps, run_budget, max_chat_tokens=budgets.max_chat_tokens_per_cve
                ),
            )
        context = progress.context
        record_offset = len(context.records)
        try:
            if run_exhaustion is not None:
                raise run_exhaustion
            run_budget.counter.check_available("run")
            with bind_execution_context(context):
                state = progress.invoke(pipeline_instance, pipeline_names)
                context.check_time()
            elapsed = context.cve_counter.elapsed_seconds()
            predicted = state["cve_labels"]
            warnings = list(state.get("pipeline_warnings", []))
            status = "degraded" if warnings else "success"
            if state.get("classification_partial"):
                status = "partial"
            entry = {
                "status": status,
                "pipeline_warnings": warnings,
                "cwe_associations": state.get("cwe_associations", []),
                "cwe_catalogue": state.get("cwe_catalogue", {}),
                "cwe_context": state.get("cwe_context", ""),
                "nvd_description": state.get("nvd_description", ""),
                "nvd_references_pages": state.get("nvd_references_pages", {}),
                "nvd_references_chunks": state.get("nvd_references_chunks", {}),
                "nvd_filtered_chunks": state.get("nvd_filtered_chunks", {}),
                "summaries": state.get("summaries", {}),
                "reference_urls": state.get("reference_urls", {}),
                "classifications": state.get("classifications", []),
                "rag_input": state.get("rag", ""),
                "classification_output": predicted,
                "classification_groups": state.get("classification_groups", []),
                "classification_assessment_complete": state.get("classification_assessment_complete", True),
                "duration_seconds": elapsed,
                "labels_motivation": state.get("labels_motivation", {}),
                "labels_confidence": state.get("labels_confidence", {}),
                **case_metadata,
            }
            _attach_request_audit(entry, context)
            if state.get("reference_focus"):
                entry["reference_focus"] = state["reference_focus"]
            if progress.timings:
                entry["stage_timings"] = progress.timings
            log["cves"][cve_id] = entry
            LOGGER.info(
                "%s %s finished: status=%s labels=%s duration=%.2fs",
                run_label,
                cve_id,
                status,
                predicted,
                elapsed,
            )
        except Exception as error:
            budget_error = _budget_error_from(error)
            if budget_error is not None and budget_error.scope == "run":
                run_exhaustion = budget_error
            details, safe_message = _serialize_pipeline_error(error, cve_id)
            if isinstance(budget_error, ChatBudgetExceeded):
                details.update(
                    message=str(budget_error),
                    required_tokens=budget_error.required_tokens,
                    available_tokens=budget_error.available_tokens,
                )
                safe_message = f"{details['stage']} stage failed for {cve_id}: {budget_error}"
            technical_error = (
                error.original_error if isinstance(error, PipelineStageError) else error
            )
            deferred = (not recovering and budget_error is None and
                        (classify_error(technical_error)[1] or credential_failure(technical_error)))
            if deferred:
                context.mark_pending(technical_error)
                context.cve_counter.pause()
                pending_cases.append(case)
                checkpoints[cve_id] = progress
                LOGGER.info("%s %s pending for recovery", run_label, cve_id)
            report_error(LOGGER, f"{run_label} {safe_message}", technical_error)
            partial_state = (
                error.partial_state if isinstance(error, PipelineStageError) else {}
            )
            error_entry = {
                "status": "pending" if deferred else "error",
                "pipeline_warnings": list(partial_state.get("pipeline_warnings", [])),
                "error": details,
                "error_message": safe_message,
                "classification_output": ["ERROR"],
                "reference_urls": partial_state.get("reference_urls", {}),
                "classification_groups": partial_state.get("classification_groups", []),
                "classification_assessment_complete": False,
                "duration_seconds": context.cve_counter.elapsed_seconds(),
                "labels_motivation": {},
                "labels_confidence": {},
                "partial_stage_counts": _partial_stage_counts(partial_state),
                **case_metadata,
            }
            _attach_request_audit(error_entry, context)
            if progress.timings:
                error_entry["stage_timings"] = progress.timings
            log["cves"][cve_id] = error_entry
        entry = log["cves"][cve_id]
        if expected is not None and entry["status"] != "pending":
            predictions = [] if entry["status"] == "error" else entry["classification_output"]
            entry["individual_scores"] = compute_individual_scores(expected, predictions, taxonomy.all_labels)
        if recovering:
            log["cves"][cve_id]["recovery_audit"] = recovery_audit
        run_records.extend(context.records[record_offset:])
        log["request_audit_summary"] = aggregate_request_records(run_records)
        log["budget_usage"] = run_budget.counter.snapshot()
        _write_log(output_file, log)
        LOGGER.debug("%s Log updated for %s", run_label, cve_id)

    statuses = [entry["status"] for entry in log["cves"].values()]
    successful = statuses.count("success")
    degraded = statuses.count("degraded")
    failed = statuses.count("error")
    if benchmark is not None:
        all_y_true: list[list[str]] = []
        all_y_pred: list[list[str]] = []
        for entry in log["cves"].values():
            all_y_true.append(entry["expected_labels"])
            all_y_pred.append([] if entry["status"] == "error" else entry["classification_output"])
        aggregation_complete = True
        if all_y_true:
            try:
                log["aggregated_scores"] = compute_grouped_scores(
                    all_y_true, all_y_pred, taxonomy.all_labels
                )
            except Exception as error:
                report_error(LOGGER, f"{run_label} Aggregate metric computation failed", error)
                aggregation_complete = False
                log["aggregated_scores"] = {
                    "error": "Aggregate metric computation failed",
                    "error_type": type(error).__name__,
                }
        else:
            log["aggregated_scores"] = {"note": "No successful predictions to aggregate."}
        log["aggregated_scores"].update(
            {
                "total": len(cases),
                "scored": len(all_y_true),
                "classifications_completed": successful + degraded,
                "successful": successful,
                "degraded": degraded,
                "partial": statuses.count("partial"),
                "failed": failed,
                "complete": aggregation_complete and len(all_y_true) == len(cases),
            }
        )
        _write_log(output_file, log)
        LOGGER.info(
            "\n%s",
            render_benchmark_results(log["cves"], log["aggregated_scores"]),
        )

    metadata["completed_at"] = _utc_timestamp()
    metadata["duration_seconds"] = round(time.monotonic() - run_started_monotonic, 3)
    _write_log(output_file, log)

    LOGGER.info(
        "%s Completed: successful=%s degraded=%s partial=%s failed=%s file=%s",
        run_label,
        successful,
        degraded,
        statuses.count("partial"),
        failed,
        output_file.resolve(),
    )
    return f"Finished: Run {run_number}" if benchmark is not None else "Finished: Classification"


def run_evaluation(
    pipeline_instance,
    pipeline_names: list[str],
    runtime_config: RuntimeConfig,
    taxonomy: Taxonomy,
    benchmark: Benchmark,
    run_number: int | None = None,
):
    """Score the selected benchmark cases in their requested order."""

    if benchmark.taxonomy_sha256 != taxonomy.fingerprint:
        raise FixtureError("Benchmark does not match the selected taxonomy")
    if run_number is None:
        run_number = runtime_config.evaluation.run_number
    run_id, started_at, output_file = _new_artifact_identity(
        f"RUN_{run_number}", runtime_config.evaluation.resolved_log_directory()
    )
    return _run_cases(
        pipeline_instance,
        pipeline_names,
        runtime_config,
        taxonomy,
        benchmark.cases,
        output_file,
        benchmark=benchmark,
        run_number=run_number,
        run_id=run_id,
        started_at=started_at,
    )


def run_classification(
    pipeline_instance,
    pipeline_names: list[str],
    runtime_config: RuntimeConfig,
    taxonomy: Taxonomy,
    cve_ids: Sequence[str],
):
    """Classify explicit CVEs without ground-truth scoring."""

    normalized_ids = [normalize_cve_id(cve_id) for cve_id in cve_ids]
    if not normalized_ids or len(normalized_ids) != len(set(normalized_ids)):
        raise FixtureError("Classification requires unique CVE IDs")
    run_id, started_at, output_file = _new_artifact_identity(
        "CLASSIFY", runtime_config.evaluation.resolved_log_directory()
    )
    return _run_cases(
        pipeline_instance,
        pipeline_names,
        runtime_config,
        taxonomy,
        normalized_ids,
        output_file,
        run_id=run_id,
        started_at=started_at,
    )


def build_pipeline(runtime_config: RuntimeConfig, taxonomy: Taxonomy):
    """Construct the configured live linear pipeline after validation."""

    LOGGER.debug("Constructing embedding client and linear pipeline")

    retry_settings = runtime_config.resilience
    embedding_settings = runtime_config.embedding
    embedding_timeout = httpx.Timeout(
        connect=embedding_settings.connect_timeout_seconds,
        read=embedding_settings.read_timeout_seconds,
        write=embedding_settings.write_timeout_seconds,
        pool=embedding_settings.pool_timeout_seconds,
    )
    embedding_http_client = DefaultHttpxClient(timeout=embedding_timeout)

    raw_embedding_model = OpenAIEmbeddings(
        model=embedding_settings.model,
        api_key=embedding_settings.api_key,
        base_url=embedding_settings.base_url,
        http_client=embedding_http_client,
        check_embedding_ctx_length=embedding_settings.check_embedding_ctx_length,
        max_retries=0,
        timeout=embedding_timeout,
    )
    embedding_model_instance = RepositoryRetryEmbeddings(
        raw_embedding_model,
        model_name=embedding_settings.model,
        retry_policy=RetryPolicy(
            max_attempts=embedding_settings.max_attempts,
            initial_backoff_seconds=retry_settings.initial_backoff_seconds,
            max_backoff_seconds=retry_settings.max_backoff_seconds,
            max_retry_after_seconds=retry_settings.max_retry_after_seconds,
        ),
        pacer=MinimumIntervalPacer(embedding_settings.request_delay_seconds),
    )

    semantic_chunker = SemanticChunkerNode(
        embed_model=embedding_model_instance,
        breakpoint_threshold_type=(
            runtime_config.semantic_chunker.breakpoint_threshold_type
        ),
        breakpoint_threshold_amount=(
            runtime_config.semantic_chunker.breakpoint_threshold_amount
        ),
        max_chunks_per_reference=(
            runtime_config.semantic_chunker.max_chunks_per_reference
        ),
        max_chunks_per_cve=runtime_config.semantic_chunker.max_chunks_per_cve,
    )

    cosine_filter = CosineFilterNode(
        query=runtime_config.cosine_filter.query,
        embed_model=embedding_model_instance,
        threshold=runtime_config.cosine_filter.threshold,
    )

    chat_settings = runtime_config.chat
    chat_timeout = httpx.Timeout(
        connect=chat_settings.connect_timeout_seconds,
        read=chat_settings.read_timeout_seconds,
        write=chat_settings.write_timeout_seconds,
        pool=chat_settings.pool_timeout_seconds,
    )
    chat_http_client = (
        anthropic.DefaultHttpxClient(timeout=chat_timeout)
        if chat_settings.resolved_provider == "anthropic"
        else DefaultHttpxClient(timeout=chat_timeout)
    )
    keys = None
    if chat_settings.api_keys:
        keys = GeminiKeys((chat_settings.api_key, *chat_settings.api_keys))
    chat_key = keys.current if keys is not None else chat_settings.api_key
    chat_pacer = MinimumIntervalPacer(chat_settings.request_delay_seconds)

    chat_options = {"http_client": chat_http_client, "include_response_headers": True,
                    "timeout": chat_timeout}
    if chat_settings.resolved_provider == "anthropic":
        # ChatAnthropic's timeout field accepts only a scalar. Inject the SDK
        # client to preserve all four configured timeout phases without conversion.
        chat_options = {"client": anthropic.Anthropic(
            api_key=chat_settings.api_key, base_url=chat_settings.base_url,
            http_client=chat_http_client, timeout=chat_timeout, max_retries=0,
        )}

    summarizer_llm = init_chat_model(
        model=chat_settings.summarizer_model,
        model_provider=chat_settings.resolved_provider,
        api_key=chat_key,
        base_url=chat_settings.base_url,
        **({"temperature": chat_settings.summarizer_temperature}
           if chat_settings.summarizer_temperature is not None else {}),
        **chat_options,
        max_retries=0,
        max_tokens=runtime_config.summarization.max_output_tokens,
    )

    classifier_llm = init_chat_model(
        model=chat_settings.classifier_model,
        model_provider=chat_settings.resolved_provider,
        api_key=chat_key,
        base_url=chat_settings.base_url,
        **({"temperature": chat_settings.classifier_temperature}
           if chat_settings.classifier_temperature is not None else {}),
        **chat_options,
        max_retries=0,
        max_tokens=runtime_config.classification.max_output_tokens,
    )

    classifier = CVEClassifierNode(
        model=classifier_llm,
        taxonomy=taxonomy,
        max_input_tokens=runtime_config.classification.max_input_tokens,
        model_name=chat_settings.classifier_model,
        retry_policy=RetryPolicy(
            max_attempts=min(3, runtime_config.classification.max_attempts),
            delays=(runtime_config.classification.first_retry_seconds, runtime_config.classification.second_retry_seconds),
            gemini_keys=keys,
            initial_backoff_seconds=retry_settings.initial_backoff_seconds,
            max_backoff_seconds=retry_settings.max_backoff_seconds,
            max_retry_after_seconds=retry_settings.max_retry_after_seconds,
        ),
        request_pacer=chat_pacer,
        max_output_tokens=runtime_config.classification.max_output_tokens,
        structured_repair_attempts=(
            runtime_config.classification.structured_repair_attempts
        ),
    )

    summarizer = CVEAwareSummarizerNode(
        model=summarizer_llm,
        labels_descriptions=taxonomy.root_descriptions,
        classification_cost=classifier.estimated_cost,
        model_name=chat_settings.summarizer_model,
        retry_policy=RetryPolicy(
            max_attempts=runtime_config.summarization.max_attempts,
            gemini_keys=keys,
            initial_backoff_seconds=retry_settings.initial_backoff_seconds,
            max_backoff_seconds=retry_settings.max_backoff_seconds,
            max_retry_after_seconds=retry_settings.max_retry_after_seconds,
        ),
        request_pacer=chat_pacer,
        max_input_tokens=runtime_config.summarization.max_input_tokens,
        max_output_tokens=runtime_config.summarization.max_output_tokens,
        structured_repair_attempts=(
            runtime_config.summarization.structured_repair_attempts
        ),
    )

    nvd_session = requests.Session()
    configured_nvd_caller = partial(
        nvd_caller,
        base_url=runtime_config.nvd.base_url,
        timeout_seconds=runtime_config.nvd.timeout_seconds,
        connect_timeout_seconds=runtime_config.nvd.connect_timeout_seconds,
        retry_policy=RetryPolicy(
            max_attempts=runtime_config.nvd.max_attempts,
            initial_backoff_seconds=retry_settings.initial_backoff_seconds,
            max_backoff_seconds=retry_settings.max_backoff_seconds,
            max_retry_after_seconds=retry_settings.max_retry_after_seconds,
        ),
        session=nvd_session,
        api_key=runtime_config.nvd.api_key,
        include_cwe=runtime_config.nvd.include_cwe,
        request_pacer=MinimumIntervalPacer(
            runtime_config.nvd.request_delay_seconds
        ),
    )
    configured_nvd_caller.__name__ = nvd_caller.__name__
    configured_scraper = partial(
        extract_md_trafilatura,
        max_pages=runtime_config.references.max_pages,
        max_attempts=runtime_config.references.max_attempts,
        connect_timeout_seconds=runtime_config.references.connect_timeout_seconds,
        read_timeout_seconds=runtime_config.references.read_timeout_seconds,
        max_redirects=runtime_config.references.max_redirects,
        max_bytes_per_reference=runtime_config.references.max_bytes_per_reference,
        max_bytes_per_cve=runtime_config.references.max_bytes_per_cve,
        max_extracted_chars_per_reference=(
            runtime_config.references.max_extracted_chars_per_reference
        ),
        max_extracted_chars_per_cve=(
            runtime_config.references.max_extracted_chars_per_cve
        ),
        retry_policy=RetryPolicy(
            max_attempts=runtime_config.references.max_attempts,
            initial_backoff_seconds=retry_settings.initial_backoff_seconds,
            max_backoff_seconds=retry_settings.max_backoff_seconds,
            max_retry_after_seconds=retry_settings.max_retry_after_seconds,
        ),
        request_pacer=MinimumIntervalPacer(0.0),
        session=requests.Session(),
    )
    configured_scraper.__name__ = extract_md_trafilatura.__name__

    pipeline = (
        lcr.RunnableLambda(configured_nvd_caller)
        | configured_scraper
        | semantic_chunker
        | cosine_filter
        | summarizer
        | formatter
        | classifier
    )

    pipeline_component_names = []
    for step in pipeline.steps:
        if hasattr(step, 'func'):
            target = step.func
            if hasattr(target, '__name__'):
                pipeline_component_names.append(target.__name__)
            else:
                pipeline_component_names.append(target.__class__.__name__)

    LOGGER.debug("Pipeline components: %s", " -> ".join(pipeline_component_names))
    return pipeline, pipeline_component_names


def main(
    *,
    verbose: bool = False,
    benchmark: bool = False,
    cve_ids: Sequence[str] = (),
    include_cwe: bool = True,
    chat_model: str | None = None,
    max_chat_tokens_per_cve: int | None = None,
):
    """Build one live pipeline for the requested CVEs, optionally with scoring."""

    if not cve_ids:
        raise ValueError("Provide one or more CVE IDs")
    normalized_ids = [normalize_cve_id(cve_id) for cve_id in cve_ids]
    if len(normalized_ids) != len(set(normalized_ids)):
        raise FixtureError("Duplicate CVE IDs are not allowed")

    configure_console(verbose=verbose)
    runtime_config = validate_runtime_config()
    if chat_model:
        runtime_config = replace(runtime_config, chat=replace(
            runtime_config.chat, classifier_model=chat_model, summarizer_model=chat_model,
        ))
    if not include_cwe:
        runtime_config = replace(runtime_config, nvd=replace(runtime_config.nvd, include_cwe=False))
    if max_chat_tokens_per_cve is not None:
        runtime_config = replace(
            runtime_config,
            budgets=replace(
                runtime_config.budgets,
                max_chat_tokens_per_cve=validate_chat_token_limit(max_chat_tokens_per_cve),
            ),
        )
    taxonomy = load_taxonomy(runtime_config.fixtures.resolved_taxonomy_file())
    selected_benchmark = None
    if benchmark:
        expected_path = runtime_config.fixtures.resolved_expected_classification_file()
        if expected_path is None:
            raise FixtureError(
                "--benchmark requires [fixtures].expected_classification_file"
            )
        selected_benchmark = load_benchmark(expected_path, taxonomy).select(normalized_ids)
    configure_console(
        verbose=verbose,
        sensitive_values=(
            runtime_config.chat.api_key,
            *runtime_config.chat.api_keys,
            runtime_config.embedding.api_key,
            runtime_config.nvd.api_key or "",
        ),
    )
    if verbose:
        LOGGER.debug(
            "\n%s",
            render_runtime_config(
                runtime_config,
                config_path=CONFIG_PATH,
                cve_count=(
                    len(selected_benchmark.cases)
                    if selected_benchmark is not None
                    else len(normalized_ids)
                ),
            ),
        )
    pipeline, pipeline_component_names = build_pipeline(runtime_config, taxonomy)
    if selected_benchmark is not None:
        return run_evaluation(
            pipeline,
            pipeline_component_names,
            runtime_config,
            taxonomy,
            selected_benchmark,
        )
    return run_classification(
        pipeline,
        pipeline_component_names,
        runtime_config,
        taxonomy,
        normalized_ids,
    )


def cli(argv: Sequence[str] | None = None) -> int:
    """Run the command-line entry point with concise top-level failures."""

    parser = argparse.ArgumentParser(
        description="Classify CVEs, optionally scoring them against configured expected classifications.",
    )
    parser.add_argument(
        "cve_ids",
        metavar="CVE-ID",
        nargs="*",
        help="one or more CVE IDs to classify",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="score the requested CVEs against the JSON selected in config.toml",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show the effective configuration and detailed stage summaries",
    )
    parser.add_argument(
        "--max-chat-tokens-per-cve",
        type=int,
        help="override the per-CVE chat token limit for this run",
    )
    parser.add_argument(
        "--no-cwe", dest="include_cwe", action="store_false",
        help="omit NVD weakness associations and their catalogue definitions from model inputs",
    )
    parser.add_argument("--chat-model", help="override both summarizer and classifier models for this run")
    args = parser.parse_args(argv)
    if args.max_chat_tokens_per_cve is not None:
        try:
            validate_chat_token_limit(args.max_chat_tokens_per_cve)
        except ValueError as error:
            parser.error(str(error))
    if not args.cve_ids:
        parser.error("provide one or more CVE IDs")
    configure_console(verbose=args.verbose)

    try:
        main(
            verbose=args.verbose,
            benchmark=args.benchmark,
            cve_ids=args.cve_ids,
            include_cwe=args.include_cwe,
            chat_model=args.chat_model,
            max_chat_tokens_per_cve=args.max_chat_tokens_per_cve,
        )
    except KeyboardInterrupt:
        LOGGER.error("ERROR Pipeline interrupted by the user")
        return 130
    except Exception as error:
        report_error(LOGGER, "Pipeline setup or execution failed", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
