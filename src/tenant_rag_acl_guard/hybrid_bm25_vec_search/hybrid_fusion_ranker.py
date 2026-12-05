"""BM25 + dense cosine heterogeneous score calibration and RRF ranker (TRAP-50)."""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from dataclasses import dataclass

from .contracts import CandidateEvidence, ScoreCalibrationStats

LATIN_NUM_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CJK_SEQ_RE = re.compile(r"[\u4e00-\u9fff]+")


@dataclass(frozen=True)
class IndexedChunkRow:
    chunk_id: str
    tenant_id: str
    doc_id: str
    revision_id: str
    title: str
    classification: str
    section_path: str
    clause_number: str
    char_start: int
    char_end: int
    raw_excerpt: str
    normalized_text: str
    excerpt_sha256: str


def tokenize_bilingual(text: str) -> list[str]:
    """Tokenize mixed Chinese + English enterprise text into Latin tokens and CJK uni/bigrams."""
    cleaned = unicodedata.normalize("NFKC", text).lower()
    tokens: list[str] = []
    tokens.extend(LATIN_NUM_RE.findall(cleaned))
    for segment in CJK_SEQ_RE.findall(cleaned):
        for ch in segment:
            tokens.append(ch)
        for idx in range(len(segment) - 1):
            tokens.append(segment[idx : idx + 2])
    return tokens


def build_hashed_dense_vector(tokens: list[str], dim: int = 64) -> list[float]:
    """Deterministic signed feature-hashing dense embedding normalized to unit L2 norm."""
    vec = [0.0] * dim
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        raw_int = int.from_bytes(digest, "little")
        bucket = raw_int % dim
        sign = 1.0 if ((raw_int >> 16) & 1) == 0 else -1.0
        weight = 1.35 if (len(tok) >= 2 and tok.isascii()) else (1.2 if len(tok) == 2 else 0.75)
        vec[bucket] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        return [0.0] * dim
    return [v / norm for v in vec]


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    return max(-1.0, min(1.0, dot))


def _mean_and_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 1.0
    mean_val = sum(values) / len(values)
    variance = sum((v - mean_val) ** 2 for v in values) / len(values)
    std_val = math.sqrt(variance)
    return mean_val, std_val


def _calibrate_series(values: list[float], floor_zero: bool = False) -> tuple[list[float], float, float]:
    """Map heterogeneous raw scores to [0, 1] using z-score logistic calibration (TRAP-50)."""
    mean_val, std_val = _mean_and_std(values)
    if std_val < 1e-9:
        calibrated = [0.0 if (floor_zero and v <= 0.0) else (0.5 if v > 0.0 else 0.0) for v in values]
        return calibrated, mean_val, std_val
    result: list[float] = []
    for val in values:
        if floor_zero and val <= 0.0:
            result.append(0.0)
            continue
        z_score = max(-6.0, min(6.0, (val - mean_val) / std_val))
        prob = 1.0 / (1.0 + math.exp(-z_score))
        result.append(prob)
    return result, mean_val, std_val


def compute_bm25_scores(
    query_tokens: list[str],
    doc_token_lists: list[list[str]],
    k1: float = 1.5,
    b: float = 0.75,
) -> tuple[list[float], list[list[str]]]:
    """Compute Okapi BM25 strictly over the authorized active chunk pool."""
    total_docs = len(doc_token_lists)
    if total_docs == 0 or not query_tokens:
        return [0.0] * total_docs, [[] for _ in range(total_docs)]

    avg_dl = sum(len(tks) for tks in doc_token_lists) / max(1, total_docs)
    df: dict[str, int] = {}
    unique_query = list(dict.fromkeys(query_tokens))
    for doc_tokens in doc_token_lists:
        seen = set(doc_tokens)
        for qtok in unique_query:
            if qtok in seen:
                df[qtok] = df.get(qtok, 0) + 1

    scores: list[float] = []
    matched_per_doc: list[list[str]] = []
    for doc_tokens in doc_token_lists:
        dl = len(doc_tokens)
        if dl == 0:
            scores.append(0.0)
            matched_per_doc.append([])
            continue
        tf: dict[str, int] = {}
        for tok in doc_tokens:
            tf[tok] = tf.get(tok, 0) + 1
        score = 0.0
        matched: list[str] = []
        for qtok in unique_query:
            freq = tf.get(qtok, 0)
            if freq == 0:
                continue
            matched.append(qtok)
            doc_freq = df.get(qtok, 0)
            idf = math.log(1.0 + (total_docs - doc_freq + 0.5) / (doc_freq + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avg_dl)))
            score += idf * ((freq * (k1 + 1.0)) / max(1e-9, denom))
        scores.append(score)
        matched_per_doc.append(matched)
    return scores, matched_per_doc


def rank_hybrid_candidates(
    query_text: str,
    pool: list[IndexedChunkRow],
    top_k: int = 5,
    bm25_k1: float = 1.5,
    bm25_b: float = 0.75,
    vector_dim: int = 64,
    rrf_k: int = 30,
    bm25_weight: float = 0.55,
    vector_weight: float = 0.45,
) -> tuple[list[CandidateEvidence], ScoreCalibrationStats]:
    """Fuse BM25 and cosine similarity via calibrated probabilities + RRF (TRAP-50)."""
    if not pool:
        return [], ScoreCalibrationStats(0, 0.0, 0.0, 0.0, 0.0, 1.0)

    query_tokens = tokenize_bilingual(query_text)
    query_vec = build_hashed_dense_vector(query_tokens, dim=vector_dim)

    doc_tokens = [
        tokenize_bilingual(f"{row.title} {row.section_path} {row.normalized_text}")
        for row in pool
    ]
    bm25_raw_list, matched_list = compute_bm25_scores(query_tokens, doc_tokens, k1=bm25_k1, b=bm25_b)
    cosine_raw_list = [
        cosine_similarity(query_vec, build_hashed_dense_vector(tks, dim=vector_dim))
        for tks in doc_tokens
    ]

    bm25_cal, bm25_mean, bm25_std = _calibrate_series(bm25_raw_list, floor_zero=True)
    cos_cal, cos_mean, cos_std = _calibrate_series(cosine_raw_list, floor_zero=False)

    bm25_order = sorted(range(len(pool)), key=lambda i: (-bm25_raw_list[i], pool[i].chunk_id))
    vec_order = sorted(range(len(pool)), key=lambda i: (-cosine_raw_list[i], pool[i].chunk_id))
    bm25_ranks = {idx: rank for rank, idx in enumerate(bm25_order, 1)}
    vec_ranks = {idx: rank for rank, idx in enumerate(vec_order, 1)}

    max_rrf = (bm25_weight + vector_weight) / (rrf_k + 1.0)
    weight_sum = max(1e-9, bm25_weight + vector_weight)

    candidates: list[CandidateEvidence] = []
    for idx, row in enumerate(pool):
        r_bm25 = bm25_ranks[idx]
        r_vec = vec_ranks[idx]
        rrf_raw = (bm25_weight / (rrf_k + r_bm25)) + (vector_weight / (rrf_k + r_vec))
        rrf_norm = rrf_raw / max(1e-9, max_rrf)
        cal_blend = (bm25_weight * bm25_cal[idx] + vector_weight * cos_cal[idx]) / weight_sum
        fused = 0.55 * cal_blend + 0.45 * rrf_norm
        if bm25_raw_list[idx] <= 0.0 and cosine_raw_list[idx] <= 0.05:
            fused *= 0.25

        candidates.append(
            CandidateEvidence(
                chunk_id=row.chunk_id,
                tenant_id=row.tenant_id,
                doc_id=row.doc_id,
                revision_id=row.revision_id,
                title=row.title,
                classification=row.classification,
                section_path=row.section_path,
                clause_number=row.clause_number,
                char_start=row.char_start,
                char_end=row.char_end,
                raw_excerpt=row.raw_excerpt,
                normalized_text=row.normalized_text,
                excerpt_sha256=row.excerpt_sha256,
                bm25_raw=round(bm25_raw_list[idx], 6),
                cosine_raw=round(cosine_raw_list[idx], 6),
                bm25_calibrated=round(bm25_cal[idx], 6),
                cosine_calibrated=round(cos_cal[idx], 6),
                rrf_score=round(rrf_norm, 6),
                fused_score=round(fused, 6),
                bm25_rank=r_bm25,
                vector_rank=r_vec,
                matched_terms=matched_list[idx][:16],
            )
        )

    candidates.sort(key=lambda c: (-c.fused_score, -c.rrf_score, c.chunk_id))
    max_bm25 = max(bm25_raw_list) if bm25_raw_list else 0.0
    max_cos = max(abs(x) for x in cosine_raw_list) if cosine_raw_list else 1.0
    scale_ratio = round(max_bm25 / max(1e-6, max_cos), 4) if max_bm25 > 0 else 1.0
    stats = ScoreCalibrationStats(
        authorized_chunk_pool=len(pool),
        bm25_mean=round(bm25_mean, 6),
        bm25_std=round(bm25_std, 6),
        cosine_mean=round(cos_mean, 6),
        cosine_std=round(cos_std, 6),
        scale_ratio=scale_ratio,
    )
    return candidates[: max(1, top_k)], stats
