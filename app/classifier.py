"""
Layer 3-4: Rule-based signal detection + classification engine.

1. Runs sensitivity rules (credentials + PII) with whitelisting.
2. Runs sensitive keyword scanning (Czech + English indicators).
3. Runs classification rules (keyword matching with TF weighting).
4. Computes confidence scores per category.
5. Assigns broad label + sensitivity level.
6. Returns structured evidence for audit trail.
"""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field, asdict

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    category: str  # "credential" | "pii" | "keyword"
    severity: str
    matched_text: str
    position: int  # char offset (-1 for keyword matches)


@dataclass
class ClassificationResult:
    doc_type: str           # e.g. "DOC-CONTRACT"
    doc_type_label: str     # e.g. "Contract"
    sensitivity: str        # e.g. "CONFIDENTIAL"
    confidence: float       # 0.0 - 1.0
    needs_review: bool      # True if below threshold
    findings: list = field(default_factory=list)
    signals: dict = field(default_factory=dict)
    keyword_hits: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [asdict(f) for f in self.findings]
        return d


class RuleEngine:
    """Stateless rule engine. Initialized with a rules dict (from rules_v1.json)."""

    def __init__(self, rules: dict, confidence_threshold: float = 0.80):
        self.rules = rules
        self.threshold = confidence_threshold
        self._compile_patterns()

    def _compile_patterns(self):
        """Pre-compile all regex patterns and keyword lists."""
        self._cred_patterns = []
        for p in self.rules["sensitivity_rules"]["credentials"]["patterns"]:
            self._cred_patterns.append({
                **p,
                "_re": re.compile(p["regex"]),
            })

        self._pii_patterns = []
        for p in self.rules["sensitivity_rules"]["pii"]["patterns"]:
            self._pii_patterns.append({
                **p,
                "_re": re.compile(p["regex"]),
            })

        self._whitelist = set(
            w.lower()
            for w in self.rules["sensitivity_rules"]["credentials"].get("whitelist", [])
        )

        # Compile sensitive keyword categories
        self._keyword_categories = []
        kw_section = self.rules.get("sensitivity_rules", {}).get("sensitive_keywords", {})
        for cat in kw_section.get("categories", []):
            keywords = []
            for kw in cat.get("keywords_cs", []) + cat.get("keywords_en", []):
                keywords.append(kw.lower())
            self._keyword_categories.append({
                "id": cat["id"],
                "name": cat["name"],
                "severity": cat["severity"],
                "keywords": keywords,
            })

        self._categories = self.rules["classification_rules"]["categories"]
        self._thresholds = self.rules["sensitivity_levels"]["thresholds"]

    def classify(self, text: str) -> ClassificationResult:
        """Run full classification pipeline on extracted text."""
        text_lower = text.lower()

        # ── Step 1: Sensitivity scan ────────────────────
        findings = []
        max_severity = "none"
        severity_order = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

        for pat in self._cred_patterns:
            for m in pat["_re"].finditer(text):
                matched = m.group(0)
                # Whitelist check: extract value after separator
                value_part = re.split(r"[:=]\s*", matched)[-1].strip().lower()
                if value_part in self._whitelist:
                    continue
                findings.append(Finding(
                    rule_id=pat["id"], rule_name=pat["name"],
                    category="credential", severity=pat["severity"],
                    matched_text=self._redact(matched), position=m.start(),
                ))
                if severity_order.get(pat["severity"], 0) > severity_order.get(max_severity, 0):
                    max_severity = pat["severity"]

        for pat in self._pii_patterns:
            for m in pat["_re"].finditer(text):
                findings.append(Finding(
                    rule_id=pat["id"], rule_name=pat["name"],
                    category="pii", severity=pat["severity"],
                    matched_text=self._redact(m.group(0)), position=m.start(),
                ))
                if severity_order.get(pat["severity"], 0) > severity_order.get(max_severity, 0):
                    max_severity = pat["severity"]

        # ── Step 1b: Sensitive keyword scan ────────────
        for kw_cat in self._keyword_categories:
            matched_keywords = []
            for kw in kw_cat["keywords"]:
                if kw in text_lower:
                    matched_keywords.append(kw)
            if matched_keywords:
                preview = ", ".join(matched_keywords[:3])
                if len(matched_keywords) > 3:
                    preview += f" (+{len(matched_keywords) - 3} more)"
                findings.append(Finding(
                    rule_id=kw_cat["id"],
                    rule_name=kw_cat["name"],
                    category="keyword",
                    severity=kw_cat["severity"],
                    matched_text=preview,
                    position=-1,
                ))
                if severity_order.get(kw_cat["severity"], 0) > severity_order.get(max_severity, 0):
                    max_severity = kw_cat["severity"]

        # ── Step 2: Sensitivity level ───────────────────
        has_crit_cred = any(f.category == "credential" and f.severity == "critical" for f in findings)
        has_high = any(f.severity in ("high", "critical") for f in findings)
        has_medium = any(f.severity == "medium" for f in findings)

        if has_crit_cred:
            sensitivity = "STRICTLY_CONFIDENTIAL"
        elif has_high:
            sensitivity = "CONFIDENTIAL"
        elif has_medium:
            sensitivity = "INTERNAL"
        else:
            sensitivity = "PUBLIC"

        # ── Step 3: Document type classification ────────
        scores = defaultdict(float)
        keyword_hits = defaultdict(list)
        total_words = max(len(text_lower.split()), 1)

        for cat in self._categories:
            if not cat["keywords"]:
                continue
            for kw in cat["keywords"]:
                kw_lower = kw.lower()
                count = text_lower.count(kw_lower)
                if count > 0:
                    # TF-weighted score: frequency normalized by doc length
                    tf = count / total_words
                    scores[cat["id"]] += tf * cat["weight"] * 100
                    keyword_hits[cat["id"]].append({"keyword": kw, "count": count})

        # Normalize scores to 0-1 confidence
        if scores:
            max_score = max(scores.values())
            best_cat_id = max(scores, key=scores.get)
            # Confidence: ratio of best to sum, capped at 0.95 for rules-only
            total_score = sum(scores.values())
            confidence = min((max_score / total_score) if total_score > 0 else 0, 0.95)
            # Boost confidence if many keywords hit
            hit_count = sum(len(v) for v in keyword_hits.values())
            if hit_count >= 5:
                confidence = min(confidence * 1.1, 0.95)
        else:
            best_cat_id = "DOC-UNKNOWN"
            confidence = 0.0

        # Look up label
        cat_info = next((c for c in self._categories if c["id"] == best_cat_id), None)
        doc_type_label = cat_info["label"] if cat_info else "Unknown"

        # ── Step 4: Determine if HITL needed ────────────
        class_threshold = self._thresholds.get(sensitivity, self.threshold)
        needs_review = confidence < class_threshold

        # If unknown type, always flag
        if best_cat_id == "DOC-UNKNOWN":
            needs_review = True

        # ── Step 5: Build evidence ──────────────────────
        signals = {
            "total_keywords_matched": sum(len(v) for v in keyword_hits.values()),
            "categories_with_hits": len(scores),
            "max_severity_finding": max_severity,
            "credential_count": sum(1 for f in findings if f.category == "credential"),
            "pii_count": sum(1 for f in findings if f.category == "pii"),
            "keyword_indicator_count": sum(1 for f in findings if f.category == "keyword"),
        }

        return ClassificationResult(
            doc_type=best_cat_id,
            doc_type_label=doc_type_label,
            sensitivity=sensitivity,
            confidence=round(confidence, 4),
            needs_review=needs_review,
            findings=findings,
            signals=signals,
            keyword_hits=dict(keyword_hits),
        )

    @staticmethod
    def _redact(text: str, keep_chars: int = 4) -> str:
        """Redact sensitive matched text, keeping first few chars for context."""
        if len(text) <= keep_chars + 3:
            return text[:2] + "***"
        return text[:keep_chars] + "***" + text[-2:]
