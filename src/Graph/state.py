from typing import Required, TypedDict

from Graph.errors import PipelineWarning


class CVEClassifierState(TypedDict, total=False):
    """
    Represents the state of the CVE classification pipeline.

    Attributes:
        cve_id: The unique identifier of the CVE.
        nvd_description: The official vulnerability description retrieved from the NVD API.
        nvd_url_references: A complete list of all external reference URLs provided by NVD.
        nvd_references_pages: A dictionary mapping each URL to its full extracted text content.
        nvd_references_chunks: A dictionary mapping each (processed) URL to its full list of 
            extracted chunks.
        reference_focus: Character counts for broad multi-CVE indexes that were narrowed to
            target-CVE excerpts before chunking.
        nvd_filtered_chunks: A dictionary mapping each URL to the subset of chunks 
            that passed the relevance filtering.
        summaries: A dictionary mapping each URL to a summary of its relevant chunks.
        rag: The final context string formatted for the classifier.
        cve_labels: The list of security labels assigned to the CVE.
        labels_motivation: A dictionary mapping each assigned label to its textual explanation/justification.
        labels_confidence: A dictionary mapping each assigned label to a confidence score (0.0 - 1.0).
        pipeline_warnings: Recoverable per-reference failures accumulated by pipeline stages.
    """
    cve_id: Required[str]
    cwe_context: str
    cwe_associations: list[dict]
    cwe_catalogue: dict
    nvd_description: str
    nvd_url_references: list[str]
    nvd_references_pages: dict[str, str]
    nvd_references_chunks: dict[str, list[str]]
    reference_focus: dict[str, dict[str, int]]
    nvd_filtered_chunks: dict[str, list[str]]
    summaries: dict[str, str]
    rag: str
    reference_urls: dict[str, str]
    classifications: list[dict]
    classification_groups: list[dict]
    classification_partial: bool
    classification_assessment_complete: bool
    cve_labels: list[str]
    labels_motivation: dict[str, str]
    labels_confidence: dict[str, float]
    pipeline_warnings: list[PipelineWarning]
