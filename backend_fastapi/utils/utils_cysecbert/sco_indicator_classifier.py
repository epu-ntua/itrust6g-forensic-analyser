"""
Zero-shot STIX SCO → indicator-type classification using CySecBERT embeddings.

CySecBERT is a fill-mask (MLM) model, so it has no built-in classifier head.
The approach:
  1. Serialise each SCO to a cybersecurity-flavoured natural-language description.
  2. Obtain mean-pooled token embeddings via the CySecBERT encoder.
  3. Compute cosine similarity against pre-encoded indicator-type anchor descriptions.
  4. Assign the closest label whose similarity exceeds `confidence_threshold`;
     return None otherwise.

Indicator types follow the STIX 2.1 open vocabulary (indicator-type-ov).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union

import torch
import torch.nn.functional as F
from transformers import AutoModel, AutoTokenizer

# ---------------------------------------------------------------------------
# STIX 2.1 indicator-type-ov anchor descriptions
# Written in security-domain language to exploit CySecBERT's domain knowledge.
# ---------------------------------------------------------------------------
INDICATOR_TYPE_DESCRIPTIONS: Dict[str, str] = {
    "anomalous-activity": (
        "Anomalous network behavior deviating from normal baseline, including port "
        "scanning, unusually high connection rates, unexpected protocol usage, traffic "
        "spikes, and reconnaissance probing that may not yet be confirmed malicious."
    ),
    "anonymization": (
        "Use of anonymization or obfuscation infrastructure such as Tor exit nodes, "
        "VPN endpoints, open proxies, bulletproof hosting, or traffic-bouncing relays "
        "designed to hide the true origin of a connection or identity."
    ),
    "benign": (
        "Legitimate, expected network activity or trusted software asset that poses no "
        "threat by itself; normal user traffic, known-good executables, or whitelisted "
        "infrastructure that does not indicate compromise or malicious intent."
    ),
    "compromised": (
        "Infrastructure or asset suspected or confirmed to be under attacker control: "
        "compromised hosts, botnet nodes, hijacked accounts, stolen credentials, "
        "watering-hole sites, or servers used as stepping stones in an intrusion."
    ),
    "malicious-activity": (
        "Confirmed malicious behavior including exploitation attempts, SQL injection, "
        "command-and-control (C2) callbacks, malware download, ransomware activity, "
        "DDoS attack traffic, brute-force credential attacks, or lateral movement."
    ),
    "attribution": (
        "Indicators linking observed activity to a known threat actor, APT group, "
        "criminal campaign, or nation-state adversary based on shared infrastructure, "
        "code signatures, TTPs, or tooling overlap."
    ),
    "unknown": (
        "Insufficient information to determine the nature of the indicator; ambiguous "
        "or context-free observable that cannot confidently be classified."
    ),
}

_LABEL_ORDER = list(INDICATOR_TYPE_DESCRIPTIONS.keys())


# ---------------------------------------------------------------------------
# SCO → natural-language serialisation
# ---------------------------------------------------------------------------

def _get(obj: Any, field: str, default: Any = None) -> Any:
    """Field access for both stix2 objects and plain dicts."""
    if isinstance(obj, dict):
        return obj.get(field, default)
    return getattr(obj, field, default)


def sco_to_text(sco: Any) -> str:
    """Convert a STIX SCO (stix2 object or dict) to a natural-language description."""
    sco_type = _get(sco, "type", "")

    if sco_type == "ipv4-addr":
        return f"IPv4 address {_get(sco, 'value')}"

    if sco_type == "ipv6-addr":
        return f"IPv6 address {_get(sco, 'value')}"

    if sco_type == "mac-addr":
        return f"MAC address {_get(sco, 'value')}"

    if sco_type == "domain-name":
        return f"Domain name {_get(sco, 'value')}"

    if sco_type == "url":
        return f"URL {_get(sco, 'value')}"

    if sco_type == "email-addr":
        return f"Email address {_get(sco, 'value')}"

    if sco_type == "autonomous-system":
        number = _get(sco, "number", "")
        name = _get(sco, "name", "")
        return f"Autonomous system AS{number} {name}".strip()

    if sco_type == "network-traffic":
        protocols = _get(sco, "protocols") or []
        proto = ", ".join(protocols) if protocols else "unknown"
        src_port = _get(sco, "src_port", "")
        dst_port = _get(sco, "dst_port", "")
        parts = [f"Network traffic using {proto} protocol"]
        if src_port:
            parts.append(f"source port {src_port}")
        if dst_port:
            parts.append(f"destination port {dst_port}")
        return ", ".join(parts)

    if sco_type == "file":
        name = _get(sco, "name") or "unnamed"
        hashes: Dict = _get(sco, "hashes") or {}
        hash_str = ""
        for algo in ("MD5", "SHA-1", "SHA-256"):
            if algo in hashes:
                hash_str = f" with {algo} hash {hashes[algo]}"
                break
        size = _get(sco, "size")
        size_str = f", size {size} bytes" if size is not None else ""
        return f"File {name}{hash_str}{size_str}"

    if sco_type == "directory":
        return f"File system directory {_get(sco, 'path')}"

    if sco_type == "process":
        name = _get(sco, "name") or ""
        pid = _get(sco, "pid")
        cmd = _get(sco, "command_line") or ""
        parts = [f"Process {name}" if name else "Process"]
        if pid is not None:
            parts.append(f"PID {pid}")
        if cmd:
            parts.append(f"command line: {cmd}")
        return ", ".join(parts)

    if sco_type == "user-account":
        user_id = _get(sco, "user_id") or ""
        account_type = _get(sco, "account_type") or "system"
        display_name = _get(sco, "display_name") or ""
        parts = [f"{account_type} user account {user_id}".strip()]
        if display_name:
            parts.append(display_name)
        return ", ".join(parts)

    if sco_type == "windows-registry-key":
        return f"Windows registry key {_get(sco, 'key')}"

    if sco_type == "email-message":
        subject = _get(sco, "subject") or "no subject"
        return f"Email message with subject: {subject}"

    if sco_type == "software":
        name = _get(sco, "name") or "unknown"
        vendor = _get(sco, "vendor") or ""
        version = _get(sco, "version") or ""
        return f"Software {name} {vendor} {version}".strip()

    if sco_type == "mutex":
        return f"Mutex named {_get(sco, 'name')}"

    if sco_type == "x509-certificate":
        subject = _get(sco, "subject") or "unknown"
        issuer = _get(sco, "issuer") or ""
        return f"X.509 certificate subject {subject} issuer {issuer}".strip()

    if sco_type == "artifact":
        mime = _get(sco, "mime_type") or "unknown"
        return f"Binary artifact of MIME type {mime}"

    return f"STIX cyber observable of type {sco_type}"


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

class SCOIndicatorClassifier:
    """
    Assigns STIX 2.1 indicator-type-ov labels to SCO objects using CySecBERT.

    Parameters
    ----------
    confidence_threshold : float
        Cosine similarity must exceed this value for any label to be assigned.
        If no label qualifies, classify_sco() returns None.  Default 0.72.
    device : str | None
        Torch device string ("cpu", "cuda", "cuda:0", …).
        Auto-detects GPU when None.
    model_name : str
        HuggingFace model ID.  Override for testing or fine-tuned variants.
    """

    DEFAULT_MODEL = "markusbayer/CySecBERT"

    def __init__(
        self,
        confidence_threshold: float = 0.72,
        device: Optional[str] = None,
        model_name: str = DEFAULT_MODEL,
    ) -> None:
        self.confidence_threshold = confidence_threshold
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.model_name = model_name

        self._tokenizer = AutoTokenizer.from_pretrained(model_name)
        self._model = AutoModel.from_pretrained(model_name).to(self.device)
        self._model.eval()
        # Hugging Face commit of the weights actually loaded (the model is not pinned).
        self.model_revision: Optional[str] = getattr(self._model.config, "_commit_hash", None)

        self._label_embeddings: Dict[str, torch.Tensor] = self._encode_labels()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _mean_pool(
        self, last_hidden_state: torch.Tensor, attention_mask: torch.Tensor
    ) -> torch.Tensor:
        """Mean pool token embeddings, ignoring padding tokens."""
        mask = attention_mask.unsqueeze(-1).expand(last_hidden_state.size()).float()
        summed = torch.sum(last_hidden_state * mask, dim=1)
        counts = torch.clamp(mask.sum(dim=1), min=1e-9)
        return summed / counts  # (batch, hidden_size)

    def _encode(self, text: str) -> torch.Tensor:
        """Return a normalised mean-pooled embedding for *text*. Shape: (1, H)."""
        inputs = self._tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True,
        ).to(self.device)
        with torch.no_grad():
            outputs = self._model(**inputs)
        embedding = self._mean_pool(outputs.last_hidden_state, inputs["attention_mask"])
        return F.normalize(embedding, p=2, dim=1)

    def _encode_batch(self, texts: List[str]) -> torch.Tensor:
        """
        Encode a list of texts in a single forward pass.

        Returns a tensor of shape (N, H) where each row is L2-normalised.
        Padding is applied to the longest sequence in the batch so the
        model sees all N inputs simultaneously.
        """
        inputs = self._tokenizer(
            texts,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True,
        ).to(self.device)
        with torch.no_grad():
            outputs = self._model(**inputs)
        embeddings = self._mean_pool(outputs.last_hidden_state, inputs["attention_mask"])
        return F.normalize(embeddings, p=2, dim=1)  # (N, H)

    def _encode_labels(self) -> Dict[str, torch.Tensor]:
        return {
            label: self._encode(desc)
            for label, desc in INDICATOR_TYPE_DESCRIPTIONS.items()
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def classify_sco(self, sco: Any) -> Optional[str]:
        """
        Assign an indicator type to a single STIX SCO.

        Parameters
        ----------
        sco : stix2 SCO object or dict
            Any STIX 2.1 Cyber Observable.

        Returns
        -------
        str | None
            One of the indicator-type-ov values, or None if the model's
            confidence is below *confidence_threshold*.
        """
        text = sco_to_text(sco)
        sco_emb = self._encode(text)

        # Cosine similarity against each label anchor (embeddings already normalised)
        similarities = {
            label: float(torch.sum(sco_emb * emb).item())
            for label, emb in self._label_embeddings.items()
        }

        # "unknown" is a fallback label; exclude it from competition so it's
        # only returned when nothing else meets the threshold.
        candidate = {k: v for k, v in similarities.items() if k != "unknown"}
        best_label = max(candidate, key=candidate.__getitem__)
        best_score = candidate[best_label]

        if best_score < self.confidence_threshold:
            return None
        return best_label

    def classify_scos(
        self, scos: List[Any]
    ) -> Dict[str, Optional[str]]:
        """
        Assign indicator types to a list of STIX SCOs.

        Parameters
        ----------
        scos : list
            List of stix2 SCO objects or plain dicts.

        Returns
        -------
        dict
            Mapping from SCO ``id`` → indicator-type string or None.
        """
        results: Dict[str, Optional[str]] = {}
        for sco in scos:
            sco_id = _get(sco, "id", "<no-id>")
            results[sco_id] = self.classify_sco(sco)
        return results

    def classify_scos_with_scores(
        self, scos: List[Any]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Like classify_scos but also returns per-label similarity scores.

        Returns
        -------
        dict
            Mapping from SCO ``id`` →
            ``{"indicator_type": str | None, "scores": {label: float}, "text": str}``
        """
        results: Dict[str, Dict[str, Any]] = {}
        for sco in scos:
            sco_id = _get(sco, "id", "<no-id>")
            text = sco_to_text(sco)
            sco_emb = self._encode(text)

            scores = {
                label: float(torch.sum(sco_emb * emb).item())
                for label, emb in self._label_embeddings.items()
            }
            candidate = {k: v for k, v in scores.items() if k != "unknown"}
            best_label = max(candidate, key=candidate.__getitem__)
            best_score = candidate[best_label]

            results[sco_id] = {
                "indicator_type": best_label if best_score >= self.confidence_threshold else None,
                "scores": scores,
                "text": text,
            }
        return results

    # ------------------------------------------------------------------
    # Batch API  (all SCOs encoded in a single forward pass)
    # ------------------------------------------------------------------

    def classify_scos_batch(
        self, scos: List[Any]
    ) -> Dict[str, Optional[str]]:
        """
        Assign indicator types to a list of STIX SCOs using a single
        batched forward pass through CySecBERT.

        All SCO text descriptions are tokenised together, padded to the
        longest sequence in the batch, and encoded in one model call.
        Similarity against every label is then computed as a single
        matrix multiplication (N_scos × N_labels).

        Parameters
        ----------
        scos : list
            List of stix2 SCO objects or plain dicts (any size).

        Returns
        -------
        dict
            Mapping from SCO ``id`` → indicator-type string or None.
        """
        if not scos:
            return {}

        sco_ids = [_get(sco, "id", "<no-id>") for sco in scos]
        texts = [sco_to_text(sco) for sco in scos]

        # (N, H) — all SCOs encoded together
        sco_matrix = self._encode_batch(texts)

        # (L, H) — label anchors stacked in fixed order
        label_names = list(self._label_embeddings.keys())
        label_matrix = torch.cat(
            [self._label_embeddings[l] for l in label_names], dim=0
        )  # (L, H)

        # (N, L) cosine similarities in one shot
        sim_matrix = torch.mm(sco_matrix, label_matrix.T)

        results: Dict[str, Optional[str]] = {}
        for i, sco_id in enumerate(sco_ids):
            sims = {label: sim_matrix[i, j].item() for j, label in enumerate(label_names)}
            candidate = {k: v for k, v in sims.items() if k != "unknown"}
            best_label = max(candidate, key=candidate.__getitem__)
            best_score = candidate[best_label]
            results[sco_id] = best_label if best_score >= self.confidence_threshold else None

        return results

    def classify_scos_with_scores_batch(
        self, scos: List[Any]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Like classify_scos_batch but also returns per-label similarity
        scores and the serialised text for each SCO.

        Parameters
        ----------
        scos : list
            List of stix2 SCO objects or plain dicts (any size).

        Returns
        -------
        dict
            Mapping from SCO ``id`` →
            ``{"indicator_type": str | None, "scores": {label: float}, "text": str}``
        """
        if not scos:
            return {}

        sco_ids = [_get(sco, "id", "<no-id>") for sco in scos]
        texts = [sco_to_text(sco) for sco in scos]

        # (N, H) — single forward pass for all SCOs
        sco_matrix = self._encode_batch(texts)

        # (L, H)
        label_names = list(self._label_embeddings.keys())
        label_matrix = torch.cat(
            [self._label_embeddings[l] for l in label_names], dim=0
        )

        # (N, L)
        sim_matrix = torch.mm(sco_matrix, label_matrix.T)

        results: Dict[str, Dict[str, Any]] = {}
        for i, sco_id in enumerate(sco_ids):
            scores = {label: sim_matrix[i, j].item() for j, label in enumerate(label_names)}
            candidate = {k: v for k, v in scores.items() if k != "unknown"}
            best_label = max(candidate, key=candidate.__getitem__)
            best_score = candidate[best_label]
            results[sco_id] = {
                "indicator_type": best_label if best_score >= self.confidence_threshold else None,
                "scores": scores,
                "text": texts[i],
            }

        return results
