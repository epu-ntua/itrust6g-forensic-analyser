"""RAG retrieval module — queries ChromaDB for ATT&CK techniques and Sigma rules."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from rich.console import Console

from sigmagen.config import RAG_TOP_K
from sigmagen.embeddings.pipeline import get_collection
from sigmagen.config import ATTACK_COLLECTION, SIGMA_COLLECTION
from sigmagen.ingestion.attack import AttackTechnique
from sigmagen.ingestion.sigma import SigmaRule

console = Console()

TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


@dataclass
class RetrievedTechnique:
    """An ATT&CK technique retrieved from the vector store."""

    technique: AttackTechnique
    score: float


@dataclass
class RetrievedRule:
    """A Sigma rule retrieved from the vector store."""

    rule: SigmaRule
    score: float


@dataclass
class RetrievalResult:
    """Combined retrieval result from both knowledge bases."""

    techniques: list[RetrievedTechnique] = field(default_factory=list)
    sigma_rules: list[RetrievedRule] = field(default_factory=list)
    query: str = ""
    query_type: str = ""  # "technique_id" | "telemetry" | "description"


class SigmaGenRetriever:
    """RAG retriever that queries both ATT&CK and Sigma ChromaDB collections."""

    def __init__(self) -> None:
        """Load both ChromaDB collections. Raises ValueError if not found."""
        self._attack_col = get_collection(ATTACK_COLLECTION)
        self._sigma_col = get_collection(SIGMA_COLLECTION)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def retrieve(self, input_text: str, n_results: int = RAG_TOP_K) -> RetrievalResult:
        """Auto-detect input type and dispatch to the appropriate retrieval method.

        If *input_text* looks like a technique ID (e.g. ``T1059.001``), route to
        ``retrieve_by_technique_id``; otherwise treat it as telemetry / description.
        """
        cleaned = input_text.strip()
        if not cleaned:
            raise ValueError("Query cannot be empty.")
        n_results = max(1, min(n_results, 20))
        if TECHNIQUE_ID_RE.match(cleaned):
            return self.retrieve_by_technique_id(cleaned, n_results=n_results)
        return self.retrieve_by_telemetry(cleaned, n_results=n_results)

    def retrieve_by_technique_id(
        self,
        technique_id: str,
        n_results: int = RAG_TOP_K,
    ) -> RetrievalResult:
        """Retrieve context for a specific ATT&CK technique ID.

        Strategy:
        1. Exact metadata filter on the attack collection.
        2. Semantic query on the attack collection for related techniques.
        3. Metadata + semantic query on the sigma collection for matching rules.
        4. Deduplicate and sort by score.
        """
        tid = technique_id.strip().upper()

        # --- ATT&CK techniques ---
        techniques: dict[str, RetrievedTechnique] = {}

        # Exact match
        exact = self._query_collection(
            self._attack_col,
            query_text=tid,
            n_results=1,
            where={"technique_id": tid},
        )
        for meta, score in exact:
            rt = self._meta_to_technique(meta, score)
            techniques[meta["technique_id"]] = rt

        # Semantic query using the technique name from exact match (or just the ID)
        query_text = tid
        if techniques:
            first = list(techniques.values())[0].technique
            query_text = f"{first.technique_id} {first.name} {' '.join(first.tactics)}"

        semantic_attack = self._query_collection(
            self._attack_col,
            query_text=query_text,
            n_results=n_results,
        )
        for meta, score in semantic_attack:
            mid = meta["technique_id"]
            if mid not in techniques or techniques[mid].score < score:
                techniques[mid] = self._meta_to_technique(meta, score)

        # --- Sigma rules ---
        sigma_rules: dict[str, RetrievedRule] = {}

        # Metadata filter: technique_ids field contains the technique ID
        sigma_meta = self._query_collection(
            self._sigma_col,
            query_text=query_text,
            n_results=n_results,
            where={"technique_ids": {"$contains": tid}},
        )
        for meta, score in sigma_meta:
            rid = meta.get("rule_id", "")
            if rid not in sigma_rules or sigma_rules[rid].score < score:
                sigma_rules[rid] = self._meta_to_rule(meta, score)

        # Semantic query on sigma collection
        sigma_semantic = self._query_collection(
            self._sigma_col,
            query_text=query_text,
            n_results=n_results,
        )
        for meta, score in sigma_semantic:
            rid = meta.get("rule_id", "")
            if rid not in sigma_rules or sigma_rules[rid].score < score:
                sigma_rules[rid] = self._meta_to_rule(meta, score)

        return RetrievalResult(
            techniques=sorted(techniques.values(), key=lambda t: t.score, reverse=True),
            sigma_rules=sorted(sigma_rules.values(), key=lambda r: r.score, reverse=True),
            query=tid,
            query_type="technique_id",
        )

    def retrieve_by_telemetry(
        self,
        telemetry_text: str,
        n_results: int = RAG_TOP_K,
    ) -> RetrievalResult:
        """Retrieve context for a free-text telemetry or attack description.

        Runs semantic similarity queries against both collections.
        """
        cleaned = telemetry_text.strip()[:1000]

        # ATT&CK techniques
        attack_results = self._query_collection(
            self._attack_col,
            query_text=cleaned,
            n_results=n_results,
        )
        techniques = [self._meta_to_technique(m, s) for m, s in attack_results]

        # Sigma rules
        sigma_results = self._query_collection(
            self._sigma_col,
            query_text=cleaned,
            n_results=n_results,
        )
        sigma_rules = [self._meta_to_rule(m, s) for m, s in sigma_results]

        return RetrievalResult(
            techniques=techniques,
            sigma_rules=sigma_rules,
            query=cleaned,
            query_type="telemetry",
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _query_collection(
        self,
        collection,
        query_text: str,
        n_results: int,
        where: dict | None = None,
    ) -> list[tuple[dict, float]]:
        """Query a ChromaDB collection and return (metadata, similarity_score) tuples.

        ChromaDB cosine distance is converted to a similarity score via
        ``1 - distance``.
        """
        kwargs: dict = {
            "query_texts": [query_text],
            "n_results": n_results,
        }
        if where is not None:
            kwargs["where"] = where

        try:
            results = collection.query(**kwargs)
        except Exception:
            return []

        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]

        pairs: list[tuple[dict, float]] = []
        for meta, dist in zip(metadatas, distances):
            score = 1.0 - dist  # cosine distance → similarity
            pairs.append((meta, score))
        return pairs

    @staticmethod
    def _meta_to_technique(meta: dict, score: float) -> RetrievedTechnique:
        """Reconstruct an AttackTechnique from ChromaDB metadata."""
        return RetrievedTechnique(
            technique=AttackTechnique(
                technique_id=meta.get("technique_id", ""),
                name=meta.get("name", ""),
                tactics=[t.strip() for t in meta.get("tactics", "").split(",") if t.strip()],
                platforms=[p.strip() for p in meta.get("platforms", "").split(",") if p.strip()],
                data_sources=[
                    d.strip() for d in meta.get("data_sources", "").split(",") if d.strip()
                ],
                is_subtechnique=meta.get("is_subtechnique", False),
                url=meta.get("url", ""),
                stix_id=meta.get("stix_id", ""),
            ),
            score=score,
        )

    @staticmethod
    def _meta_to_rule(meta: dict, score: float) -> RetrievedRule:
        """Reconstruct a SigmaRule from ChromaDB metadata."""
        tags = [t.strip() for t in meta.get("tags", "").split(",") if t.strip()]
        return RetrievedRule(
            rule=SigmaRule(
                rule_id=meta.get("rule_id", ""),
                title=meta.get("title", ""),
                status=meta.get("status", ""),
                level=meta.get("level", ""),
                tags=tags,
                logsource={
                    k: meta.get(f"logsource_{k}", "")
                    for k in ("category", "product", "service")
                    if meta.get(f"logsource_{k}")
                },
                author=meta.get("author", ""),
                file_path=meta.get("file_path", ""),
            ),
            score=score,
        )
