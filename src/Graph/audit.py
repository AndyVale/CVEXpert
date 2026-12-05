"""Per-request telemetry and cooperative request, time, and chat budgets."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
import time
from threading import Lock
from typing import Any, Iterator


def estimate_tokens(text: str) -> int:
    """Return the project's conservative provider-neutral token estimate."""

    return math.ceil(1.2 * len(text.encode("utf-8")) / 3)


class BudgetExceeded(RuntimeError):
    """A request, wall-clock, or chat budget was exhausted."""

    def __init__(self, scope: str, budget: str):
        self.scope = scope
        self.budget = budget
        super().__init__(f"{scope} {budget} budget exhausted")


class ChatBudgetExceeded(BudgetExceeded):
    """The next chat attempt and the reserved classification exceed the balance."""

    def __init__(self, required: int, available: int):
        super().__init__("CVE", "chat token")
        self.required_tokens = required
        self.available_tokens = available
        self.args = (f"CVE chat token budget requires {required} tokens ({available} available)",)


@dataclass
class ChatBudget:
    limit: int | None
    used: int = 0
    excluded: int = 0
    pending_attempt: int | None = None
    minimum_classification: int | None = None
    final_classification: int | None = None
    omitted_references: list[dict[str, Any]] = field(default_factory=list)

    def check(self, required: int) -> None:
        if self.limit is not None:
            available = max(0, self.limit - self.used)
            if required > available:
                raise ChatBudgetExceeded(required, available)

    def snapshot(self) -> dict[str, Any]:
        return {
            "limit": self.limit,
            "operational_tokens": self.used,
            "recovery_excluded_tokens": self.excluded,
            "audit_tokens": self.used + self.excluded,
            "pending_attempt": self.pending_attempt,
            "minimum_classification_tokens": self.minimum_classification,
            "final_classification_tokens": self.final_classification,
            "omitted_references": list(self.omitted_references),
            "omitted_reference_count": len(self.omitted_references),
        }


@dataclass(frozen=True)
class BudgetCaps:
    max_requests: int
    max_seconds: float


@dataclass
class _BudgetCounter:
    caps: BudgetCaps
    clock: Any = time.monotonic
    started_at: float = field(init=False)
    paused_at: float | None = field(default=None, init=False)
    requests: int = 0
    tokens: int = 0
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        self.started_at = self.clock()

    def pause(self) -> None:
        self.paused_at = self.clock()

    def resume(self) -> None:
        if self.paused_at is not None:
            self.started_at += self.clock() - self.paused_at
            self.paused_at = None

    def elapsed_seconds(self) -> float:
        now = self.clock() if self.paused_at is None else self.paused_at
        return now - self.started_at

    def remaining_seconds(self) -> float:
        return self.caps.max_seconds - self.elapsed_seconds()

    def check_time(self, scope: str) -> None:
        if self.remaining_seconds() <= 0:
            raise BudgetExceeded(scope, "time")

    def reserve_request(self, scope: str, estimated_tokens: int) -> None:
        with self._lock:
            self._check_reservation(scope)
            self.requests += 1
            self.tokens += estimated_tokens

    def _check_reservation(self, scope: str) -> None:
        self.check_time(scope)
        if self.requests + 1 > self.caps.max_requests:
            raise BudgetExceeded(scope, "request")

    def check_reservation(self, scope: str) -> None:
        with self._lock:
            self._check_reservation(scope)

    def check_available(self, scope: str) -> None:
        """Fail before starting another unit when no request capacity remains."""

        with self._lock:
            self.check_time(scope)
            if self.requests >= self.caps.max_requests:
                raise BudgetExceeded(scope, "request")

    def reconcile_tokens(self, estimated: int, actual: int) -> None:
        with self._lock:
            self.tokens += actual - estimated

    def snapshot(self) -> dict[str, int | float]:
        return {
            "requests": self.requests,
            "tokens": self.tokens,
            "elapsed_seconds": round(self.elapsed_seconds(), 3),
            "max_requests": self.caps.max_requests,
            "max_seconds": self.caps.max_seconds,
        }


@dataclass
class RunBudget:
    counter: _BudgetCounter

    @classmethod
    def create(cls, caps: BudgetCaps, *, clock: Any = time.monotonic) -> RunBudget:
        return cls(_BudgetCounter(caps, clock=clock))


@dataclass
class ExecutionContext:
    """Mutable telemetry for one CVE plus a shared run budget."""

    cve_id: str
    cve_counter: _BudgetCounter
    run_budget: RunBudget
    chat_budget: ChatBudget
    records: list[dict[str, Any]] = field(default_factory=list)
    terminal_chat_error: tuple[BaseException, int] | None = field(default=None, repr=False)

    @classmethod
    def create(
        cls,
        cve_id: str,
        cve_caps: BudgetCaps,
        run_budget: RunBudget,
        *,
        clock: Any = time.monotonic,
        max_chat_tokens: int | None = None,
    ) -> ExecutionContext:
        return cls(
            cve_id, _BudgetCounter(cve_caps, clock=clock), run_budget, ChatBudget(max_chat_tokens)
        )

    def remaining_seconds(self) -> float:
        return min(
            self.cve_counter.remaining_seconds(),
            self.run_budget.counter.remaining_seconds(),
        )

    def check_time(self) -> None:
        self.run_budget.counter.check_time("run")
        self.cve_counter.check_time("CVE")

    def authorize_request(self, estimated_tokens: int = 0, *, chat_reserve: int | None = None) -> None:
        if chat_reserve is not None:
            self.chat_budget.check(estimated_tokens + chat_reserve)
        self.run_budget.counter.check_reservation("run")
        self.cve_counter.check_reservation("CVE")
        self.run_budget.counter.reserve_request("run", estimated_tokens)
        self.cve_counter.reserve_request("CVE", estimated_tokens)
        if chat_reserve is not None:
            self.chat_budget.used += estimated_tokens

    def reconcile_tokens(self, estimated: int, actual: int, *, is_chat: bool = False) -> None:
        self.run_budget.counter.reconcile_tokens(estimated, actual)
        self.cve_counter.reconcile_tokens(estimated, actual)
        if is_chat:
            self.chat_budget.used += actual - estimated

    def add_record(self, record: dict[str, Any]) -> int:
        request_index = len(self.records) + 1
        self.records.append({**record, "request_index": request_index})
        return request_index

    def mark_pending(self, error: BaseException) -> None:
        failure = self.terminal_chat_error
        if failure is not None and failure[0] is error:
            self.chat_budget.pending_attempt = failure[1]

    def resume_pending(self) -> None:
        self.cve_counter.resume()
        index = self.chat_budget.pending_attempt
        if index is not None and not self.chat_budget.excluded:
            excluded = self.records[index - 1]["total_tokens"]
            self.chat_budget.excluded = excluded
            self.chat_budget.used -= excluded
        self.terminal_chat_error = None

    def budget_snapshot(self) -> dict[str, Any]:
        return {
            "cve": self.cve_counter.snapshot(),
            "run": self.run_budget.counter.snapshot(),
        }

    def aggregate(self) -> dict[str, Any]:
        return aggregate_request_records(self.records)


def aggregate_request_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate a CVE or run list of safe request audit records."""

    totals: dict[str, Any] = {
        "requests": len(records),
        "retries": sum(1 for record in records if record.get("attempt", 1) > 1),
        "repairs": sum(
            1 for record in records if str(record.get("operation", "")).endswith("_repair")
        ),
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "estimated_token_records": 0,
        "pacing_seconds": 0.0,
        "retry_delay_seconds": 0.0,
        "latency_seconds": 0.0,
        "by_stage": {},
    }
    for record in records:
        stage = str(record.get("stage", "unknown"))
        stage_totals = totals["by_stage"].setdefault(
            stage,
            {
                "requests": 0,
                "retries": 0,
                "repairs": 0,
                "tokens": 0,
                "latency_seconds": 0.0,
            },
        )
        stage_totals["requests"] += 1
        if record.get("attempt", 1) > 1:
            stage_totals["retries"] += 1
        if str(record.get("operation", "")).endswith("_repair"):
            stage_totals["repairs"] += 1
        for key in ("input_tokens", "output_tokens", "total_tokens"):
            value = int(record.get(key) or 0)
            totals[key] += value
            if key == "total_tokens":
                stage_totals["tokens"] += value
        if record.get("token_usage_source") == "estimate":
            totals["estimated_token_records"] += 1
        for key in ("pacing_seconds", "retry_delay_seconds", "latency_seconds"):
            value = float(record.get(key) or 0.0)
            totals[key] += value
            if key == "latency_seconds":
                stage_totals["latency_seconds"] += value
    for key in ("pacing_seconds", "retry_delay_seconds", "latency_seconds"):
        totals[key] = round(totals[key], 3)
    for values in totals["by_stage"].values():
        values["latency_seconds"] = round(values["latency_seconds"], 3)
    return totals


_CURRENT_CONTEXT: ContextVar[ExecutionContext | None] = ContextVar(
    "cvexpert_execution_context", default=None
)
_CURRENT_SCOPE: ContextVar[dict[str, str | None]] = ContextVar(
    "cvexpert_request_scope",
    default={"stage": "unknown", "operation": "request", "source": None, "model": None},
)


@contextmanager
def bind_execution_context(context: ExecutionContext) -> Iterator[ExecutionContext]:
    token = _CURRENT_CONTEXT.set(context)
    try:
        yield context
    finally:
        _CURRENT_CONTEXT.reset(token)


@contextmanager
def request_scope(
    *, stage: str, operation: str, source: str | None = None, model: str | None = None
) -> Iterator[None]:
    token = _CURRENT_SCOPE.set(
        {"stage": stage, "operation": operation, "source": source, "model": model}
    )
    try:
        yield
    finally:
        _CURRENT_SCOPE.reset(token)


def current_execution_context() -> ExecutionContext | None:
    return _CURRENT_CONTEXT.get()


def current_request_scope() -> dict[str, str | None]:
    return dict(_CURRENT_SCOPE.get())


def mark_last_request_invalid(error_category: str) -> None:
    """Mark the latest successful transport attempt as an invalid model result."""

    context = current_execution_context()
    if context is None or not context.records:
        return
    record = context.records[-1]
    if record.get("status") == "success":
        record["status"] = "invalid_output"
        record["error_category"] = error_category
        record["result_category"] = error_category


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
