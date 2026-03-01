"""
Policy Store: manages classification rules, DLP patterns, sensitivity
levels, thresholds, and whitelists in MongoDB.

Every change is versioned with who/when/what metadata for ISO audit.
The RuleEngine reloads from this store instead of a static JSON file.
"""

import copy
import json
import logging
import re
from datetime import datetime, timezone
from typing import Optional

from pymongo import MongoClient, DESCENDING
from pymongo.collection import Collection

logger = logging.getLogger(__name__)

# ── Defaults loaded from JSON on first init ─────────────
_COLLECTION_CATEGORIES = "policy_categories"
_COLLECTION_PATTERNS = "policy_patterns"
_COLLECTION_SENSITIVITY = "policy_sensitivity"
_COLLECTION_WHITELIST = "policy_whitelist"
_COLLECTION_KEYWORDS = "policy_keywords"
_COLLECTION_CHANGELOG = "policy_changelog"


class PolicyStore:
    """CRUD operations for all classification policy data, backed by MongoDB."""

    def __init__(self, mongo_uri: str):
        self.client = MongoClient(mongo_uri)
        self.db = self.client.docclass
        self._ensure_indexes()

    def _ensure_indexes(self):
        self.db[_COLLECTION_CATEGORIES].create_index("cat_id", unique=True)
        self.db[_COLLECTION_PATTERNS].create_index("rule_id", unique=True)
        self.db[_COLLECTION_SENSITIVITY].create_index("level", unique=True)
        self.db[_COLLECTION_KEYWORDS].create_index("kw_id", unique=True)
        self.db[_COLLECTION_CHANGELOG].create_index("timestamp")

    # ── Seed from JSON ──────────────────────────────────
    def seed_from_json(self, rules: dict, author: str = "system"):
        """Import rules from JSON file. Re-seeds if version has changed."""
        new_version = rules.get("version", "0.0.0")

        # Check if we need to re-seed (version change or first run)
        meta = self.db["policy_meta"].find_one({"key": "version"})
        current_version = meta["value"] if meta else None

        if current_version == new_version:
            return False  # Already up to date

        logger.info("Policy seed: %s -> %s, clearing and re-seeding...",
                     current_version or "(none)", new_version)

        # Always clear all policy collections before seeding
        for coll in [_COLLECTION_CATEGORIES, _COLLECTION_PATTERNS,
                     _COLLECTION_SENSITIVITY, _COLLECTION_WHITELIST,
                     _COLLECTION_KEYWORDS]:
            self.db[coll].delete_many({})

        now = datetime.now(timezone.utc)

        # Categories
        for cat in rules["classification_rules"]["categories"]:
            self.db[_COLLECTION_CATEGORIES].insert_one({
                "cat_id": cat["id"],
                "label": cat["label"],
                "label_cs": cat.get("label_cs", ""),
                "keywords": cat["keywords"],
                "weight": cat["weight"],
                "enabled": True,
                "created_at": now, "updated_at": now,
            })

        # Patterns (credentials + PII)
        for group_key in ("credentials", "pii"):
            group = rules["sensitivity_rules"][group_key]
            for pat in group["patterns"]:
                self.db[_COLLECTION_PATTERNS].insert_one({
                    "rule_id": pat["id"],
                    "name": pat["name"],
                    "group": group_key,
                    "regex": pat["regex"],
                    "severity": pat["severity"],
                    "enabled": True,
                    "created_at": now, "updated_at": now,
                })

        # Sensitive keyword categories
        kw_section = rules.get("sensitivity_rules", {}).get("sensitive_keywords", {})
        for cat in kw_section.get("categories", []):
            self.db[_COLLECTION_KEYWORDS].insert_one({
                "kw_id": cat["id"],
                "name": cat["name"],
                "severity": cat["severity"],
                "keywords_cs": cat.get("keywords_cs", []),
                "keywords_en": cat.get("keywords_en", []),
                "enabled": True,
                "created_at": now,
            })

        # Sensitivity levels
        for level, threshold in rules["sensitivity_levels"]["thresholds"].items():
            self.db[_COLLECTION_SENSITIVITY].insert_one({
                "level": level, "threshold": threshold, "created_at": now,
            })

        # Whitelist
        for val in rules["sensitivity_rules"]["credentials"].get("whitelist", []):
            self.db[_COLLECTION_WHITELIST].insert_one({
                "value": val, "created_at": now,
            })

        # Store version
        self.db["policy_meta"].update_one(
            {"key": "version"},
            {"$set": {"key": "version", "value": new_version}},
            upsert=True,
        )

        self._log_change(author, "seed", "all",
                         f"Seeded from rules_v1.json v{new_version}")
        return True

    # ════════════════════════════════════════════════════════
    # CATEGORIES
    # ════════════════════════════════════════════════════════
    def list_categories(self) -> list:
        return list(self.db[_COLLECTION_CATEGORIES].find(
            {}, {"_id": 0}
        ).sort("cat_id", 1))

    def get_category(self, cat_id: str) -> Optional[dict]:
        return self.db[_COLLECTION_CATEGORIES].find_one(
            {"cat_id": cat_id}, {"_id": 0}
        )

    def upsert_category(self, cat_id: str, label: str, label_cs: str,
                        keywords: list, weight: float, enabled: bool,
                        author: str):
        now = datetime.now(timezone.utc)
        existing = self.get_category(cat_id)
        self.db[_COLLECTION_CATEGORIES].update_one(
            {"cat_id": cat_id},
            {"$set": {
                "label": label,
                "label_cs": label_cs,
                "keywords": keywords,
                "weight": weight,
                "enabled": enabled,
                "updated_at": now,
            }, "$setOnInsert": {"created_at": now}},
            upsert=True,
        )
        action = "update" if existing else "create"
        self._log_change(author, action, f"category:{cat_id}",
                         f"label={label}, keywords={len(keywords)}, weight={weight}, enabled={enabled}")

    def delete_category(self, cat_id: str, author: str):
        self.db[_COLLECTION_CATEGORIES].delete_one({"cat_id": cat_id})
        self._log_change(author, "delete", f"category:{cat_id}", "Deleted")

    # ════════════════════════════════════════════════════════
    # DLP PATTERNS
    # ════════════════════════════════════════════════════════
    def list_patterns(self, group: Optional[str] = None) -> list:
        query = {}
        if group:
            query["group"] = group
        return list(self.db[_COLLECTION_PATTERNS].find(
            query, {"_id": 0}
        ).sort("rule_id", 1))

    def get_pattern(self, rule_id: str) -> Optional[dict]:
        return self.db[_COLLECTION_PATTERNS].find_one(
            {"rule_id": rule_id}, {"_id": 0}
        )

    def upsert_pattern(self, rule_id: str, name: str, group: str,
                       regex: str, severity: str, enabled: bool,
                       author: str):
        # Validate regex compiles
        try:
            re.compile(regex)
        except re.error as e:
            raise ValueError(f"Invalid regex: {e}")

        now = datetime.now(timezone.utc)
        existing = self.get_pattern(rule_id)
        self.db[_COLLECTION_PATTERNS].update_one(
            {"rule_id": rule_id},
            {"$set": {
                "name": name,
                "group": group,
                "regex": regex,
                "severity": severity,
                "enabled": enabled,
                "updated_at": now,
            }, "$setOnInsert": {"created_at": now}},
            upsert=True,
        )
        action = "update" if existing else "create"
        self._log_change(author, action, f"pattern:{rule_id}",
                         f"name={name}, group={group}, severity={severity}, enabled={enabled}")

    def delete_pattern(self, rule_id: str, author: str):
        self.db[_COLLECTION_PATTERNS].delete_one({"rule_id": rule_id})
        self._log_change(author, "delete", f"pattern:{rule_id}", "Deleted")

    # ════════════════════════════════════════════════════════
    # SENSITIVITY LEVELS & THRESHOLDS
    # ════════════════════════════════════════════════════════
    def list_sensitivity_levels(self) -> list:
        return list(self.db[_COLLECTION_SENSITIVITY].find(
            {}, {"_id": 0}
        ).sort("threshold", 1))

    def update_threshold(self, level: str, threshold: float, author: str):
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("Threshold must be between 0.0 and 1.0")
        self.db[_COLLECTION_SENSITIVITY].update_one(
            {"level": level},
            {"$set": {"threshold": threshold}},
        )
        self._log_change(author, "update", f"threshold:{level}",
                         f"threshold={threshold}")

    # ════════════════════════════════════════════════════════
    # WHITELIST
    # ════════════════════════════════════════════════════════
    def list_whitelist(self) -> list:
        return [d["value"] for d in self.db[_COLLECTION_WHITELIST].find({}, {"_id": 0, "value": 1})]

    def add_whitelist(self, value: str, author: str):
        if not self.db[_COLLECTION_WHITELIST].find_one({"value": value}):
            self.db[_COLLECTION_WHITELIST].insert_one({
                "value": value,
                "created_at": datetime.now(timezone.utc),
            })
            self._log_change(author, "create", f"whitelist:{value}", "Added")

    def remove_whitelist(self, value: str, author: str):
        self.db[_COLLECTION_WHITELIST].delete_one({"value": value})
        self._log_change(author, "delete", f"whitelist:{value}", "Removed")

    # ════════════════════════════════════════════════════════
    # BUILD RULES DICT (for RuleEngine compatibility)
    # ════════════════════════════════════════════════════════
    def list_keyword_categories(self) -> list:
        return list(self.db[_COLLECTION_KEYWORDS].find(
            {}, {"_id": 0}
        ).sort("kw_id", 1))

    def build_rules_dict(self) -> dict:
        """Assemble the full rules dict from DB, matching rules_v1.json format."""
        categories = self.list_categories()
        cred_patterns = self.list_patterns("credentials")
        pii_patterns = self.list_patterns("pii")
        kw_categories = self.list_keyword_categories()
        levels = {s["level"]: s["threshold"] for s in self.list_sensitivity_levels()}
        whitelist = self.list_whitelist()

        return {
            "sensitivity_rules": {
                "credentials": {
                    "description": "Detect passwords, API keys, SSH keys, tokens",
                    "patterns": [
                        {"id": p["rule_id"], "name": p["name"],
                         "regex": p["regex"], "severity": p["severity"]}
                        for p in cred_patterns if p.get("enabled", True)
                    ],
                    "whitelist": whitelist,
                },
                "pii": {
                    "description": "Detect personal identifiable information",
                    "patterns": [
                        {"id": p["rule_id"], "name": p["name"],
                         "regex": p["regex"], "severity": p["severity"]}
                        for p in pii_patterns if p.get("enabled", True)
                    ],
                },
                "sensitive_keywords": {
                    "description": "Keywords indicating sensitive content",
                    "categories": [
                        {"id": k["kw_id"], "name": k["name"],
                         "severity": k["severity"],
                         "keywords_cs": k.get("keywords_cs", []),
                         "keywords_en": k.get("keywords_en", [])}
                        for k in kw_categories if k.get("enabled", True)
                    ],
                },
            },
            "classification_rules": {
                "description": "Document type classification",
                "categories": [
                    {"id": c["cat_id"], "label": c["label"],
                     "label_cs": c.get("label_cs", ""),
                     "keywords": c["keywords"], "weight": c["weight"]}
                    for c in categories if c.get("enabled", True)
                ],
            },
            "sensitivity_levels": {
                "thresholds": levels,
            },
        }

    # ════════════════════════════════════════════════════════
    # EXPORT / IMPORT
    # ════════════════════════════════════════════════════════
    def export_json(self) -> str:
        """Export current policy as JSON string (for Git versioning / backup)."""
        data = self.build_rules_dict()
        data["_exported_at"] = datetime.now(timezone.utc).isoformat()
        return json.dumps(data, indent=2, ensure_ascii=False)

    # ════════════════════════════════════════════════════════
    # CHANGELOG
    # ════════════════════════════════════════════════════════
    def list_changelog(self, limit: int = 50) -> list:
        return list(self.db[_COLLECTION_CHANGELOG].find(
            {}, {"_id": 0}
        ).sort("timestamp", DESCENDING).limit(limit))

    def _log_change(self, author: str, action: str, target: str, detail: str):
        self.db[_COLLECTION_CHANGELOG].insert_one({
            "author": author,
            "action": action,
            "target": target,
            "detail": detail,
            "timestamp": datetime.now(timezone.utc),
        })
