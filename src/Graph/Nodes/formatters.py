from Graph.errors import PipelineStageError
from Graph.reporting import get_logger
from Graph.state import CVEClassifierState


LOGGER = get_logger("format")


def formatter(state: CVEClassifierState, *, report: bool = True) -> CVEClassifierState:
    cve_id = state.get("cve_id", "Unknown")
    if report:
        LOGGER.debug("Classification-context formatting started for %s", cve_id)
    try:
        nvd_desc = state["nvd_description"]
        summaries = state["summaries"]
        if not isinstance(nvd_desc, str) or not nvd_desc.strip():
            raise ValueError("nvd_description must be a non-empty string")
        if not isinstance(summaries, dict):
            raise TypeError("summaries must be a dictionary")
    except (KeyError, TypeError, ValueError) as error:
        raise PipelineStageError(
            stage="format",
            cve_id=cve_id,
            error=error,
            safe_message="Required formatter input is missing or invalid",
        ) from error

    reference_urls = {}
    sections = []
    for url, summary in summaries.items():
        if summary:
            ref = f"REF_{len(sections) + 1}"
            reference_urls[ref] = url
            sections.append(f"[{ref}]\n{summary}")
    references_text = "\n\n".join(sections) or "No additional technical references provided."

    rag_text = f"""--- PRIMARY SOURCE: NVD DESCRIPTION ---
[NVD]
{nvd_desc}

{state.get("cwe_context", "")}

--- SECONDARY SOURCES: TECHNICAL SUMMARIES ---
{references_text}
"""
    if report:
        LOGGER.debug(
            "Classification-context formatting completed for %s: summaries=%s context_chars=%s",
            cve_id,
            len(summaries),
            len(rag_text),
        )
    return {**state, "rag": rag_text, "reference_urls": reference_urls}
