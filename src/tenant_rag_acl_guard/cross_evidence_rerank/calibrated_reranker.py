"""Cross-evidence feature scoring and temperature-calibrated refusal gate (TRAP-44)."""

from __future__ import annotations

import math
import re
import unicodedata

from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import CandidateEvidence

from .contracts import EvidenceAssessment, RerankDecision, RerankPolicy

CODE_OR_NUM_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")

CN_STOP_BIGRAMS = frozenset(
    {
        "请问", "什么", "多少", "怎么", "是否", "可以", "需要", "关于", "一下", "我们",
        "如何", "哪些", "这个", "那个", "现在", "规定", "政策", "制度", "流程",
    }
)
EN_STOP_WORDS = frozenset(
    {
        "the", "and", "for", "with", "what", "when", "where", "how", "is", "are",
        "was", "were", "can", "does", "do", "to", "of", "in", "on", "at", "about",
    }
)


def extract_grounding_units(text: str) -> list[str]:
    """Extract informative lexical units (Latin/codes + CJK bigrams) for grounding verification."""
    norm = unicodedata.normalize("NFKC", text).lower()
    units: list[str] = []
    seen: set[str] = set()

    def push(unit: str) -> None:
        if unit and unit not in seen:
            seen.add(unit)
            units.append(unit)

    for tok in CODE_OR_NUM_RE.findall(norm):
        if len(tok) >= 2 and tok not in EN_STOP_WORDS:
            push(tok)
    for seg in CJK_RUN_RE.findall(norm):
        if len(seg) == 1:
            continue
        for idx in range(len(seg) - 1):
            bg = seg[idx : idx + 2]
            if bg not in CN_STOP_BIGRAMS:
                push(bg)
    if not units:
        for seg in CJK_RUN_RE.findall(norm):
            for ch in seg:
                push(ch)
    return units


def compute_proximity_bonus(matched_units: list[str], text_lower: str) -> float:
    """Measure how tightly matched query terms co-occur inside a candidate clause."""
    if len(matched_units) < 2:
        return 0.0
    positions = [text_lower.find(unit) for unit in matched_units]
    valid = sorted(pos for pos in positions if pos >= 0)
    if len(valid) < 2:
        return 0.0
    span = valid[-1] - valid[0]
    if span <= 40:
        return 1.0
    if span >= 260:
        return 0.1
    return round(1.0 - 0.9 * ((span - 40) / 220.0), 4)


def calibrate_logit(raw_logit: float, temperature: float, bias: float) -> float:
    """Temperature-scaled sigmoid calibration (TRAP-44)."""
    scaled = max(-18.0, min(18.0, (raw_logit - bias) / max(1e-6, temperature)))
    return 1.0 / (1.0 + math.exp(-scaled))


def compute_expected_calibration_error(
    confidences: list[float],
    correctness: list[int],
    num_bins: int = 5,
) -> float:
    """Compute binned Expected Calibration Error (ECE) for calibration audit diagnostics."""
    if not confidences or len(confidences) != len(correctness):
        return 0.0
    total = len(confidences)
    ece = 0.0
    for bin_idx in range(num_bins):
        low = bin_idx / num_bins
        high = (bin_idx + 1) / num_bins
        indices = [
            i
            for i, conf in enumerate(confidences)
            if (low <= conf < high) or (bin_idx == num_bins - 1 and conf == 1.0)
        ]
        if not indices:
            continue
        avg_conf = sum(confidences[i] for i in indices) / len(indices)
        avg_acc = sum(correctness[i] for i in indices) / len(indices)
        ece += (len(indices) / total) * abs(avg_conf - avg_acc)
    return round(ece, 6)


def assess_candidate_evidence(
    query_text: str,
    candidate: CandidateEvidence,
    policy: RerankPolicy,
) -> EvidenceAssessment:
    """Compute fine-grained cross-evidence grounding coverage and calibrated confidence."""
    q_units = extract_grounding_units(query_text)
    body_lower = unicodedata.normalize("NFKC", f"{candidate.title} {candidate.section_path} {candidate.normalized_text}").lower()
    head_lower = unicodedata.normalize("NFKC", f"{candidate.title} {candidate.section_path}").lower()

    if q_units:
        supported = [u for u in q_units if u in body_lower]
        head_hits = [u for u in q_units if u in head_lower]
        coverage = len(supported) / len(q_units)
        heading_align = len(head_hits) / len(q_units)
    else:
        supported = []
        coverage = 0.0
        heading_align = 0.0

    proximity = compute_proximity_bonus(supported, body_lower)
    lexical_signal = min(1.0, candidate.bm25_raw / 6.0) if candidate.bm25_raw > 0 else 0.0
    cosine_signal = max(0.0, candidate.cosine_raw)

    # Combine cross-evidence grounding with calibrated first-stage retrieval strength.
    raw_logit = (
        1.75 * coverage
        + 0.85 * candidate.fused_score
        + 0.55 * lexical_signal
        + 0.45 * cosine_signal
        + 0.35 * heading_align
        + 0.25 * proximity
        - (1.45 if coverage < 0.15 else 0.0)
        - (0.85 if candidate.bm25_raw <= 0.0 and cosine_signal < 0.2 else 0.0)
    )
    confidence = calibrate_logit(raw_logit, temperature=policy.temperature, bias=policy.logit_bias)
    return EvidenceAssessment(
        candidate=candidate,
        grounding_coverage=round(coverage, 4),
        heading_alignment=round(heading_align, 4),
        proximity_bonus=round(proximity, 4),
        raw_logit=round(raw_logit, 4),
        calibrated_confidence=round(confidence, 4),
        supported_tokens=supported[:16],
    )


def rerank_and_gate(
    query_text: str,
    candidates: list[CandidateEvidence],
    policy: RerankPolicy,
) -> RerankDecision:
    """Rerank authorized candidates and enforce calibrated OOD/ungrounded refusal gate (TRAP-44)."""
    policy.validate()
    if not candidates:
        return RerankDecision(
            query_text=query_text,
            refused=True,
            refusal_reason="NO_AUTHORIZED_EVIDENCE",
            top_confidence=0.0,
            top_grounding_coverage=0.0,
            selected_evidence=[],
            rejected_evidence_count=0,
            calibration_temperature=policy.temperature,
        )

    assessed = [assess_candidate_evidence(query_text, cand, policy) for cand in candidates]
    assessed.sort(
        key=lambda a: (
            -a.calibrated_confidence,
            -a.grounding_coverage,
            -a.candidate.fused_score,
            a.candidate.chunk_id,
        )
    )

    top = assessed[0]
    if top.grounding_coverage < policy.min_grounding_coverage:
        return RerankDecision(
            query_text=query_text,
            refused=True,
            refusal_reason="ENTITY_GROUNDING_MISS",
            top_confidence=top.calibrated_confidence,
            top_grounding_coverage=top.grounding_coverage,
            selected_evidence=[],
            rejected_evidence_count=len(assessed),
            calibration_temperature=policy.temperature,
        )

    if top.calibrated_confidence < policy.min_calibrated_confidence:
        return RerankDecision(
            query_text=query_text,
            refused=True,
            refusal_reason="LOW_CALIBRATED_CONFIDENCE",
            top_confidence=top.calibrated_confidence,
            top_grounding_coverage=top.grounding_coverage,
            selected_evidence=[],
            rejected_evidence_count=len(assessed),
            calibration_temperature=policy.temperature,
        )

    selected: list[EvidenceAssessment] = []
    for item in assessed:
        if len(selected) >= policy.max_citations:
            break
        if (
            item.calibrated_confidence >= policy.min_calibrated_confidence * 0.85
            and item.grounding_coverage >= policy.min_grounding_coverage * 0.75
        ):
            selected.append(item)

    if not selected:
        selected = [top]

    return RerankDecision(
        query_text=query_text,
        refused=False,
        refusal_reason="",
        top_confidence=top.calibrated_confidence,
        top_grounding_coverage=top.grounding_coverage,
        selected_evidence=selected,
        rejected_evidence_count=max(0, len(assessed) - len(selected)),
        calibration_temperature=policy.temperature,
    )
