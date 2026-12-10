# CVExpert

CVExpert is an evidence-backed, multi-label CVE classification pipeline. It retrieves a CVE from NVD, extracts technical evidence from ranked references, filters and summarizes that evidence, and asks an LLM to select labels from a configured JSON taxonomy.

The active implementation on `main` is a linear LangChain pipeline. The `graphCVExpert` branch is retained only as a historical LangGraph experiment.

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- OpenAI-compatible chat and embedding endpoints

Install the locked dependency set from the repository root:

```bash
uv sync --python 3.12
```

`pyproject.toml` declares the direct dependencies and supported Python version. `uv.lock` pins the complete environment. There is no `requirements.txt`.

## Configuration

Copy the tracked template to the ignored local configuration file:

```bash
cp config.example.toml config.toml
```

`config.toml` contains complete endpoint URLs, API keys, model identifiers, stage parameters, and the evaluation output location. The application passes each `base_url` through unchanged, so it can point to any compatible remote service or local server. No `.env` file is required.

Replace the `[chat].api_key` and `[embedding].api_key` placeholders in your local copy. The two values may be identical when one credential serves both endpoints. The real `config.toml` and local variants such as `config.production.toml` are ignored by Git; only `config.example.toml`, which must contain placeholders rather than real credentials, is tracked. Never force-add a real configuration file.

The loader rejects missing tables, unknown settings, empty API keys, and invalid URLs or ranges before constructing clients. Secret fields are excluded from the configuration object's representation to reduce accidental logging.

`[fixtures].taxonomy_file` selects the required taxonomy JSON. `[fixtures].expected_classification_file` is optional and is read only with `--benchmark`. Paths are resolved from the repository root. Three pairs are provided in `fixtures/flat`, `fixtures/hierarchical`, and `fixtures/hybrid`; select both paths from the same folder when benchmarking. Their label IDs, descriptions, parent links, benchmark rationales, sources, and fingerprints are preserved. The benchmark loader checks that the selected case file matches the taxonomy fingerprint.

`[classification].max_input_tokens` sets an approximate input budget for each classifier call. The classifier estimates rendered prompt and schema tokens using `ceil(1.2 × UTF-8 bytes ÷ 3)` and splits labels into groups when needed. This estimate is provider-neutral and does not guarantee a provider's actual token count. If the evidence cannot fit with even one label, that CVE ends with a classifier error rather than silently dropping evidence.

`[chat].request_delay_seconds`, `[embedding].request_delay_seconds`, and `[nvd].request_delay_seconds` set independent minimum intervals between consecutive outbound attempts. Chat pacing is shared by summarization and classification, embedding pacing is shared by semantic chunking and cosine filtering, and one NVD pacer is shared across the run. SDK retries are disabled: `[resilience]` and each stage's `max_attempts` provide the bounded, observable retry policy for transient network errors, HTTP 408/409/425/429, and 5xx responses. `Retry-After` is honored only within the configured delay and remaining deadline.

For Gemini 3.1 Flash-Lite, set both chat models to `gemini-3.1-flash-lite` and use Google's OpenAI-compatible base URL `https://generativelanguage.googleapis.com/v1beta/openai/`. For runs without `API_KEYS`, set either `[chat].api_key` or `[chat].api_keys = ["first-key", "second-key"]` in the ignored local configuration. Summarization and classification share the active key. Quota, rate limits and explicit credential rejections can advance to the next key. Server and transport failures retain the active key. Keys subject to a shared provider quota may all fail. Each outbound attempt is paced, budgeted and audited. The optional process environment variable `API_KEYS` supplies one or more comma-separated Gemini chat keys and overrides the TOML chat credentials for that process. The embedding key comes exclusively from `[embedding].api_key` in the TOML.

The optional `[nvd].api_key` enables authenticated NVD access. The tracked template leaves it commented and uses `6.1` seconds to add slight headroom over the public limit of five requests per rolling 30-second window.

`[references]` bounds redirects, connect/read timeouts, downloaded bytes, and extracted characters. Reference URLs must use credential-free HTTP(S), and each initial or redirected host must resolve only to public addresses. Only supported textual content types are accepted. `[semantic_chunker]` caps chunks per reference and CVE; `[summarization]` and `[classification]` cap estimated input and generated output tokens.

`[budgets]` enforces request and monotonic wall-clock limits per CVE and run. Every external attempt counts, including retries, redirects, and structured-output repairs. Run exhaustion records untouched remaining CVEs as budget errors without contacting external services.

Set the optional positive integer `[budgets].max_chat_tokens_per_cve` to cap the combined summarizer and classifier budget for each CVE. The suggested initial value for Gemini on hybrid is **40,000**. Three Claude/hybrid runs had 144 evaluable CVEs across the runs, a 90th percentile of 24,294 chat tokens and a maximum of 33,838. Gemini/hybrid usage still needs measurement. Request estimates may exceed observed usage. With the setting omitted, chat has no cumulative ceiling and the pipeline skips reserve calculations. Embedding tokens remain in the audit and have no cumulative token ceiling.

Before the first chat call, the pipeline estimates classification on NVD/CWE evidence using the formatted prompt, schema and maximum output for every label group. It records a local error if the minimum exceeds the available budget and continues with the next CVE. Sources are considered in pipeline order. A summary attempt must fit alongside the classifier's reserve with room for its projected output, using the configured summarizer output limit under the byte-based estimator. The classifier's reserve is recalculated from actual retained text. The same check applies to retries and repairs. If only some sources fit, the CVE is classified with retained evidence, marked `degraded`, and scored in benchmark mode. If reported usage exceeds the reservation, the full usage is charged and subsequent requests are checked against the updated balance.

`[embedding].check_embedding_ctx_length` controls LangChain's OpenAI-specific tokenization and automatic length splitting. `false` sends raw text, which is accepted by a broader range of OpenAI-compatible endpoints; callers must then keep inputs within the selected model's limits.

## Run

Classify one or more CVEs without ground truth or scoring:

```bash
uv run python src/CVE_expert_seq.py CVE-2021-27103 CVE-2024-27443
```

Add `--benchmark` to score only those CVEs against the configured expected-classification JSON:

```bash
uv run python src/CVE_expert_seq.py --benchmark CVE-2021-27103 CVE-2024-27443
```

The optional `--max-chat-tokens-per-cve 50000` sets the limit for that invocation in either mode. It takes precedence over the TOML value and is included in the effective configuration fingerprint and run metadata.

At least one CVE ID is required in either mode. With `--benchmark`, every requested CVE must appear in the expected-classification file; otherwise setup fails before any live requests. Other cases in that file may be omitted. Results follow command-line order, and benchmark coverage and scores include only requested CVEs. Accuracy means the fraction of scored CVEs whose complete label set matches exactly; precision, recall, and F1 are reported with both micro and support-weighted averaging. At completion, benchmark mode prints an aligned table containing each CVE's status, expected and predicted labels, per-CVE metrics, aggregate metrics, and coverage. Every selected CVE contributes once with its final predictions. Partial cases use validated labels and operational errors score as empty predictions. The log retains each final status. `scored` counts evaluated cases and `classifications_completed` counts successful and degraded classifications. Unsuffixed precision, recall and F1 keys retain their micro meaning. Classification-only mode does not print a score table. Add `-v` or `--verbose` for recoverable warnings, a safe configuration table, and stage-level summaries. Normal output includes run and CVE lifecycle messages, progress bars, terminal errors, and completion.

Console messages are written through `tqdm`, so verbose warnings and errors do not corrupt active progress bars. Warnings are yellow and errors are red in an interactive terminal. Set the standard `NO_COLOR` environment variable to disable ANSI colors. Technical diagnostics are shortened to one line, and configured API keys are redacted; the configuration table reports credentials only as `configured`. Recoverable warnings remain recorded in the JSON artifact even when normal mode does not print them.

This is a live workflow: it contacts NVD, downloads external pages, and invokes the configured embedding and chat endpoints. Requests have bounded retries, explicit timeouts, pacing, and run/CVE budgets, but there is no persistent cache or provider token-per-minute scheduler. Review the likely request volume and service cost before running it.

Every run selects a new artifact name. Benchmark files use `logs/RUN_<number>_<UTC timestamp>_<UUID prefix>.json`; classification files use the analogous `logs/CLASSIFY_<UTC timestamp>_<UUID prefix>.json`. Existing artifacts, including historical `logs/RUN_0.json`, are never selected as a new run target. Checkpoints are written to a same-directory temporary file, flushed, synchronized, and atomically replaced. Classification artifacts omit expected labels and scores; benchmark artifacts retain each case's rationale and sources.

Each current artifact (schema version 7) records a UUID, zero-based benchmark run number, UTC start/completion times, monotonic durations, pipeline structure, taxonomy and prompt/schema versions, Git revision/dirty state, direct dependency versions, and a secret-free configuration fingerprint. Each CVE includes safe request-attempt telemetry and aggregate request, retry, repair, token, pacing, and latency totals. Telemetry retains provider request IDs and selected rate-limit headers when available, but never prompts, responses, credentials, or raw exception messages.

Schema 4 adds `pipeline_metadata.max_chat_tokens_per_cve` and each CVE's `chat_budget`. The latter records `limit`, `operational_tokens`, `audit_tokens` (all chat attempts), `recovery_excluded_tokens`, `pending_attempt` (the 1-based CVE request index), `minimum_classification_tokens`, and `final_classification_tokens`. Disabled or uncomputed limits and estimates are `null`. `omitted_references` lists each affected source and its reason, together with required and available tokens for aggregate budget omissions. `omitted_reference_count` gives the number of skipped sources. Local chat budget errors also include `required_tokens` and `available_tokens` in `error`. Each request record identifies chat via `is_chat` and carries its `request_index`. The combined request audit still counts embeddings and chat. Historical artifacts retain their original schemas.

### Verify a prediction

From schema 6 onward, open the CVE's `classifications` array. Each final label has a
model-reported confidence from 0 to 1 and an `evidence` list. Each entry gives
a verbatim `quote`, a `reference` and an `explanation` of how the quote supports
the label. Look up `REF_1`, `REF_2`, etc. in `reference_urls`, then use the URL
as the key in `summaries`. A quote from `NVD` is checked against `nvd_description`.
CWE context informs classification but is outside the set of citable passages.

Each positive label needs evidence. Both reserved outcomes allow empty evidence
and explanations. The classifier allows at most one correction per group for any schema,
label or citation error. The correction includes the original context and candidates,
the rejected response and the validation problem. It can select different labels.
Both usable responses count toward the token budget. If the correction cannot fit or
validation still fails, the CVE is marked `partial`. Only previously validated
positive predictions survive. A truncated classifier response (finish reason `length`) consumes its reported tokens and uses the same correction allowance. The audit marks it as invalid output.
Technical classifier failures retry the same request up to twice, with configurable
`[classification].first_retry_seconds` and `second_retry_seconds` (30 and 60 by default).
The audit records technical attempts and waits, and the operational chat budget releases
their estimated tokens. A reviewer still needs to judge whether each quote supports
the predicted label. Confidence is a model assessment.

Group-level judgments remain in `classification_groups`. Final details follow the
same most-specific selection as `classification_output`. If multiple groups
contribute the same final reserved outcome, the final record uses the lowest
reported confidence among those groups and collects their evidence.

Each CVE entry records `stage_timings` for the live linear pipeline, including a stage that failed. Durations are wall-clock seconds and include service latency and request pacing; they are useful for locating slow stages but do not by themselves separate server time from waiting.

Before semantic chunking, a reference of at least 50,000 characters that mentions at least 100 distinct CVE IDs is treated as a broad vulnerability index. When it contains the requested CVE, chunking uses 2,000 characters of context on either side of each matching identifier. The complete extracted page remains in the log, and `reference_focus` records the original and focused character counts. Target-specific advisories and broad indexes without the requested CVE are left unchanged.

## Pipeline

```text
CVE ID
  -> NVD description and ranked references
  -> extracted reference pages
  -> semantic chunks
  -> cosine-filtered evidence
  -> per-reference summaries
  -> formatted classification context
  -> validated labels from the selected taxonomy
  -> per-CVE results, with scores in benchmark mode
```

The summarizer uses root-label descriptions for broad guidance. The classifier evaluates every label across one or more calls, includes each label's ancestors as context, and retains the most specific supported labels. It returns `no_matching_label` only when every group completes with sufficient information and no match. The flat, hierarchical, and hybrid fixtures all use the same linear pipeline; larger sets can require more classifier calls per CVE.

An individual reference scrape, chunk, filter, or summary failure produces a warning and a `degraded` result when usable evidence remains. Query-embedding failure, loss of every non-empty reference during filtering, budget exhaustion, NVD failure, formatting-precondition failure, or classifier failure produces an explicit `error`; operational failures are never converted into a valid-looking `no_matching_label` label. Malformed structured output receives one corrective request. A second malformed summary skips that reference, while a second malformed classification remains terminal.

The filter obtains its query embedding during the first CVE that has chunks to filter. If that request fails, the failure is logged for that CVE and later CVEs can retry it. Console diagnostics keep the stage and CVE visible and summarize HTML gateway errors without printing the page body.

## Offline verification

The automated suite uses standard-library `unittest` and fakes all external services:

```bash
PYTHONPATH=src uv run python -m unittest discover -s tests -v
uv run python -m compileall -q src tests
uv lock --check
uv pip check
git diff --check
```

See [IMPLEMENTATION_REPORT.md](IMPLEMENTATION_REPORT.md) for the complete JSON-fixture migration, live debugger investigation, timing results, and remaining bottlenecks.

Recorded CWE context is constructed in application code from NVD weakness associations,
normalized and deduplicated across sources (placeholders excluded). Definitions come
from the bundled MITRE catalogue in `fixtures/cwe/catalogue.json`, including release
and source XML hash provenance. No runtime catalogue request or LLM reconstruction
occurs. Missing assignments and unavailable definitions are stated explicitly; an
unreadable catalogue retains identifiers with unavailable definitions. NVD retrieval
failures remain terminal. Both active LLM stages include this supporting context in
their rendered input budgets. Associations and catalogue metadata persist in logs.

Classification schemas reserve two exclusive outcomes: `no_matching_label` means
sufficient information was available to assess the candidates and none was supported;
`not_enough_information` means the evidence was insufficient. Neither is a custom
label. Across groups, positive labels win and ancestor removal still applies. With
no positives, any uncertain group yields `not_enough_information`; only unanimous
completed no-match groups yield `no_matching_label`. Logs preserve group candidate
IDs and responses, plus `classification_assessment_complete` (false if any group is
uncertain). An unprocessed or failed group is a terminal error, with completed group
records preserved; it never becomes either outcome. Recoverable reference failures
continue to produce degraded results.

Version 2 artifacts introduced explicit outcomes, classifier schema `cve-labels-v2` and prompt
`taxonomy-most-specific-v3`. Legacy `NONE` model and benchmark inputs are rejected,
including after bounded repair: their ambiguity cannot be resolved automatically.
Historical artifacts are left unchanged; consumers must inspect their schema version.
No supplied benchmark cases required migration. Outcome IDs are included in metric
classes, so uncertainty and no-match score distinctly. Identifier/schema validation
checks structure and membership; it does not establish semantic correctness.

The configuration template selects the hybrid taxonomy (84 labels) and its 50-case benchmark.

Native Anthropic chat endpoints are supported for summarization and classification.
`[chat].provider` accepts `auto` (default), `openai`, or `anthropic`. Auto selects
Anthropic only for the `api.anthropic.com` hostname; other endpoints retain the
OpenAI-compatible client. For a native Anthropic gateway set `provider = "anthropic"`;
for an OpenAI-compatible gateway serving Claude set `provider = "openai"`. Set
`base_url` to the provider's API root, not its Messages resource URL. Existing stage
budgets, validators, pacing, repair and repository retries apply to both clients;
SDK retries remain disabled.

Embeddings remain a separate OpenAI-compatible service. Anthropic does not provide
an embeddings endpoint: Claude chat support cannot fix a filter-stage embedding
`APIConnectionError`. That error requires checking the configured embedding service,
network access and API compatibility. No automatic provider or credential substitution
is performed for embeddings.

`[chat].classifier_temperature` and `summarizer_temperature` are optional,
independently. Omit these keys for models that reject sampling parameters (including
Claude Haiku 5.5); omission sends no `temperature` parameter and uses provider
behavior. Explicit numeric values remain validated and forwarded for models that
accept them. The tracked OpenAI-compatible example retains `0.0`; remove these
settings when switching it to such Claude models. No failed-request fallback silently
changes sampling settings.


### Recovery during a run

In artifact schema 3, a terminal stage failure from a transient external service
or rejected credential can produce a `pending` checkpoint. Both CLI modes
process the remaining CVEs, then retry each pending CVE once from the failed
stage. Earlier stage outputs are held in memory for the current process.
A second terminal failure closes the entry as `error`. Local budget failures
remain terminal, and individual reference warnings retain their usual handling.

The CVE timer pauses in the pending queue while the run timer continues.
Request counts and the token audit remain cumulative. In schema 5 a chat HTTP
4xx/5xx or transport failure immediately releases that attempt's token estimate
from the operational budget, including before a retry or key switch. The request
audit retains the estimate and its `excluded_chat_tokens`. The chat budget
reports their sum as `technical_failure_excluded_tokens`. This is an accounting
estimate; a timeout alone cannot establish what the provider billed. Model
responses, including invalid structured output, and their repair calls still
count. Pending recovery records the opening balance and cumulative exclusions
in `recovery_audit`; it does not release the same estimate again.
Benchmark metrics use each final evaluable prediction once.

### VS Code hybrid budget comparison

Run the following from the workspace root after `uv sync` to add or refresh the
three profiles in `.vscode/launch.json`. The script reads the 50 CVE IDs in
fixture order and preserves other entries in a JSON-formatted launcher.

```bash
uv run python - <<'PY'
import json
from pathlib import Path

path = Path(".vscode/launch.json")
launch = json.loads(path.read_text()) if path.exists() else {"version": "0.2.0"}
fixture = Path("fixtures/hybrid/expected-classification.json")
ids = [case["cve_id"] for case in json.loads(fixture.read_text())["cases"]]
profiles = []
inputs = []
for limit in (20000, 25000, 50000):
    size = f"{limit // 1000}k"
    name = f"Hybrid Gemini {size}"
    input_id = f"geminiApiKeys{size}"
    inputs.append({
        "id": input_id,
        "type": "promptString",
        "description": f"{name} Gemini API keys (comma-separated)",
        "password": True,
    })
    profiles.append({
        "name": name,
        "type": "debugpy",
        "request": "launch",
        "program": "${workspaceFolder}/src/CVE_expert_seq.py",
        "cwd": "${workspaceFolder}",
        "python": "${workspaceFolder}/.venv/bin/python",
        "console": "integratedTerminal",
        "consoleTitle": name,
        "env": {"API_KEYS": "${input:" + input_id + "}"},
        "args": ["--benchmark", "--max-chat-tokens-per-cve", str(limit),
                 *(["--no-cwe"] if limit == 50000 else []), *ids],
    })
names = [profile["name"] for profile in profiles]
compound = "Hybrid Gemini 20k / 25k / 50k"
launch["configurations"] = [
    item for item in launch.get("configurations", []) if item["name"] not in names
] + profiles
launch["compounds"] = [
    item for item in launch.get("compounds", []) if item["name"] != compound
] + [{"name": compound, "configurations": names}]
input_ids = {item["id"] for item in inputs}
launch["inputs"] = [
    item for item in launch.get("inputs", []) if item["id"] not in input_ids
] + inputs
path.parent.mkdir(exist_ok=True)
path.write_text(json.dumps(launch, indent=4) + "\n")
PY
```

With the Python Debugger extension installed and the local TOML selecting the
hybrid fixture pair, choose **Hybrid Gemini 20k / 25k / 50k** in Run and Debug.
VS Code prompts separately for each run with a masked input labeled 20k, 25k or 50k. Enter one Gemini chat key or a comma-separated list in rotation order.
All three runs use the embedding key from the local TOML. Each run opens a
named integrated terminal and writes its own artifact with its effective budget.
The ordinary local TOML setting remains 40,000. Pacing is per process. The three runs can share provider
quotas, which can affect retries, recovery, and elapsed time.

Use `--no-cwe` in either CLI mode to omit structured NVD weakness associations and local CWE definitions from summarization and classification. The 50k VS Code profile uses this flag. The 20k and 25k profiles include CWE evidence. Run metadata records the setting as `include_nvd_cwe`.
