"""Conversational coreference & ellipsis resolver over tenant-scoped session history."""

from __future__ import annotations

import re

from .contracts import DialogTurn, RewrittenQuery, SessionEntityState

POLICY_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Z]{2,6}(?:-[A-Z]{2,6})*-\d{2,4}(?:-[A-Z0-9]+)?(?![A-Za-z0-9_-])"
)
QUOTED_ENTITY_RE = re.compile(r"[《「\"']([^《》「」\"']{2,24})[》」\"']")
CN_POLICY_PHRASE_RE = re.compile(
    r"([\u4e00-\u9fffA-Za-z0-9]{2,12}(?:政策|制度|规范|流程|方案|标准|手册|津贴|报销|补贴|权限|审批|合同|协议|假期|清单))"
)
EN_DOMAIN_PHRASE_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_-]{2,20}\s+(?:policy|standard|handbook|allowance|guideline|budget|quota|approval))\b",
    re.IGNORECASE,
)
# Confidential project codenames that carry the entity-memory revocation scenario
# (e.g. "Project-Orion", "Project Orion", "Project：Orion"). Unicode CJK chars are
# word characters in regex, so look-around boundaries are used instead of \b after the token.
PROJECT_CODENAME_RE = re.compile(
    r"(?<![A-Za-z0-9])Project\s*[-_：:]?\s*[A-Z][A-Za-z0-9]{1,24}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
CAPITALIZED_CODENAME_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z][a-z]{2,20}-[A-Z][a-z]{2,20}(?:-\d{2,4})?(?![A-Za-z0-9])"
)
CN_CONFIDENTIAL_PROJECT_RE = re.compile(
    r"([一-鿿]{2,10}(?:机密项目|保密项目|秘密项目|涉密项目|重点项目|项目代号))"
)

CN_PRONOUNS = (
    "该政策",
    "该制度",
    "该规范",
    "该流程",
    "该方案",
    "这份规定",
    "这份政策",
    "这个流程",
    "这项制度",
    "上述条款",
    "上述规定",
    "那个方案",
    "它的",
    "它们",
    "它",
    "其中",
    "其",
)

EN_PRONOUN_RE = re.compile(
    r"\b(that policy|this policy|this rule|that rule|those limits|those rules|the policy|its|it|them|they)\b",
    re.IGNORECASE,
)

ELLIPSIS_LEAD_RE = re.compile(
    r"^(?:那|那么|还有|另外|如果|若是|请问|顺便问下|what about|how about|and for|and what if)",
    re.IGNORECASE,
)
SHORT_FOLLOWUP_CLUE_RE = re.compile(
    r"(?:上限|额度|几天|多久|谁审批|怎么审|怎么报|例外|条件|比例|天数|金额|生效|截止|limit|quota|days|approv|exception|rate)",
    re.IGNORECASE,
)

CN_STOP_PREFIXES = ("请问", "帮我查", "查一下", "查询", "关于", "一下", "我们", "公司", "员工", "如果", "那么")


def _clean_cn_entity(raw_entity: str) -> str:
    entity = raw_entity.strip()
    changed = True
    while changed:
        changed = False
        for prefix in CN_STOP_PREFIXES:
            if entity.startswith(prefix) and len(entity) > len(prefix) + 2:
                entity = entity[len(prefix) :]
                changed = True
    for marker in ("的", "中", "里", "是", "有"):
        if marker in entity:
            tail = entity.rsplit(marker, 1)[-1]
            if len(tail) >= 3:
                entity = tail
    return entity.strip()


def extract_salient_entities(text: str) -> list[str]:
    """Extract ordered, deduplicated domain entities (policy codes, quoted titles, policy nouns)."""
    found: list[str] = []
    seen: set[str] = set()

    def push(candidate: str) -> None:
        cleaned = candidate.strip()
        if len(cleaned) < 2:
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            found.append(cleaned)

    for match in POLICY_CODE_RE.findall(text):
        push(match)
    for match in QUOTED_ENTITY_RE.findall(text):
        push(match)
    for match in CN_POLICY_PHRASE_RE.findall(text):
        cleaned = _clean_cn_entity(match)
        if len(cleaned) >= 3:
            push(cleaned)
    for match in EN_DOMAIN_PHRASE_RE.findall(text):
        push(match)
    for match in PROJECT_CODENAME_RE.findall(text):
        push(match.strip())
    for match in CAPITALIZED_CODENAME_RE.findall(text):
        push(match.strip())
    for match in CN_CONFIDENTIAL_PROJECT_RE.findall(text):
        cleaned = _clean_cn_entity(match)
        if len(cleaned) >= 3:
            push(cleaned)
    return found


def build_session_entity_state(
    tenant_id: str,
    session_id: str,
    history: list[DialogTurn],
    decay: float = 0.82,
) -> SessionEntityState:
    """Aggregate salient entities across prior turns with exponential recency weighting."""
    scores: dict[str, float] = {}
    canonical: dict[str, str] = {}
    total = len(history)
    for idx, turn in enumerate(history):
        age = total - 1 - idx
        weight = decay**age
        entities = list(turn.resolved_entities) or extract_salient_entities(turn.rewritten_query)
        for rank, entity in enumerate(entities):
            key = entity.lower()
            canonical.setdefault(key, entity)
            rank_bonus = 1.0 / (1.0 + 0.35 * rank)
            scores[key] = scores.get(key, 0.0) + weight * rank_bonus

    ranked = sorted(
        ((canonical[k], round(v, 4)) for k, v in scores.items()),
        key=lambda item: (-item[1], item[0]),
    )
    active_topic = ranked[0][0] if ranked else ""
    return SessionEntityState(
        tenant_id=tenant_id,
        session_id=session_id,
        ranked_entities=ranked,
        active_topic=active_topic,
        turn_count=total,
    )


def resolve_query_coreference(
    tenant_id: str,
    session_id: str,
    user_query: str,
    history: list[DialogTurn],
    decay: float = 0.82,
) -> RewrittenQuery:
    """Rewrite pronouns and elliptical follow-ups using active session entity state."""
    cleaned_query = re.sub(r"\s+", " ", user_query).strip()
    current_entities = extract_salient_entities(cleaned_query)
    state = build_session_entity_state(tenant_id, session_id, history, decay=decay)
    antecedent = state.active_topic

    matched_pronouns: list[str] = []
    rewritten = cleaned_query
    warnings: list[str] = []

    for pronoun in CN_PRONOUNS:
        if pronoun in rewritten:
            matched_pronouns.append(pronoun)
            if antecedent:
                replacement = f"{antecedent}的" if pronoun == "它的" else antecedent
                rewritten = rewritten.replace(pronoun, replacement)

    en_matches = EN_PRONOUN_RE.findall(rewritten)
    if en_matches:
        matched_pronouns.extend(en_matches)
        if antecedent:
            def _en_sub(match: re.Match[str]) -> str:
                token = match.group(0).lower()
                return f"{antecedent}'s" if token == "its" else antecedent

            rewritten = EN_PRONOUN_RE.sub(_en_sub, rewritten)

    ellipsis_expanded = False
    has_pronoun = bool(matched_pronouns)
    if has_pronoun and not antecedent:
        warnings.append("UNRESOLVED_COREF_NO_HISTORY")
    elif not has_pronoun and not current_entities and antecedent:
        is_short_followup = len(cleaned_query) <= 28 and (
            bool(ELLIPSIS_LEAD_RE.search(cleaned_query))
            or bool(SHORT_FOLLOWUP_CLUE_RE.search(cleaned_query))
        )
        if is_short_followup:
            rewritten = f"{antecedent}：{cleaned_query}"
            ellipsis_expanded = True

    combined_entities = extract_salient_entities(rewritten)
    if antecedent and antecedent.lower() not in {e.lower() for e in combined_entities} and (has_pronoun or ellipsis_expanded):
        combined_entities.insert(0, antecedent)

    was_rewritten = rewritten != cleaned_query
    return RewrittenQuery(
        tenant_id=tenant_id,
        session_id=session_id,
        original_query=cleaned_query,
        rewritten_query=rewritten,
        was_rewritten=was_rewritten,
        resolved_antecedent=antecedent if was_rewritten else "",
        matched_pronouns=matched_pronouns,
        extracted_entities=combined_entities,
        ellipsis_expanded=ellipsis_expanded,
        warnings=warnings,
    )
