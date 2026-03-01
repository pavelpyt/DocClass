"""
Audit trail: every processed document gets a full record in MongoDB.
Supports HITL review workflow and metrics aggregation.
"""

import logging
from datetime import datetime, timezone
from typing import Optional

from pymongo import MongoClient
from pymongo.collection import Collection

logger = logging.getLogger(__name__)


class AuditStore:
    def __init__(self, mongo_uri: str):
        self.client = MongoClient(mongo_uri)
        self.db = self.client.docclass
        self._ensure_indexes()

    def _ensure_indexes(self):
        self.jobs.create_index("status")
        self.jobs.create_index("created_at")
        self.jobs.create_index("result.sensitivity")
        self.jobs.create_index("result.doc_type")
        self.jobs.create_index("result.needs_review")

    @property
    def jobs(self) -> Collection:
        return self.db.classification_jobs

    def create_job(self, filename: str, file_hash: str) -> str:
        doc = {
            "filename": filename,
            "file_hash": file_hash,
            "status": "pending",        # pending | processing | classified | reviewed
            "created_at": datetime.now(timezone.utc),
            "updated_at": datetime.now(timezone.utc),
            "extraction": None,
            "result": None,
            "review": None,
        }
        r = self.jobs.insert_one(doc)
        return str(r.inserted_id)

    def update_extraction(self, job_id: str, extraction_meta: dict):
        from bson import ObjectId
        self.jobs.update_one(
            {"_id": ObjectId(job_id)},
            {"$set": {
                "extraction": extraction_meta,
                "updated_at": datetime.now(timezone.utc),
            }},
        )

    def update_result(self, job_id: str, result: dict):
        from bson import ObjectId
        status = "needs_review" if result.get("needs_review") else "classified"
        self.jobs.update_one(
            {"_id": ObjectId(job_id)},
            {"$set": {
                "result": result,
                "status": status,
                "updated_at": datetime.now(timezone.utc),
            }},
        )

    def submit_review(self, job_id: str, reviewer: str,
                      approved_label: Optional[str] = None,
                      approved_sensitivity: Optional[str] = None,
                      is_false_positive: bool = False,
                      notes: str = ""):
        from bson import ObjectId
        review = {
            "reviewer": reviewer,
            "reviewed_at": datetime.now(timezone.utc),
            "approved_label": approved_label,
            "approved_sensitivity": approved_sensitivity,
            "is_false_positive": is_false_positive,
            "notes": notes,
        }
        self.jobs.update_one(
            {"_id": ObjectId(job_id)},
            {"$set": {
                "review": review,
                "status": "reviewed",
                "updated_at": datetime.now(timezone.utc),
            }},
        )

    def get_job(self, job_id: str) -> Optional[dict]:
        from bson import ObjectId
        doc = self.jobs.find_one({"_id": ObjectId(job_id)})
        if doc:
            doc["_id"] = str(doc["_id"])
        return doc

    def list_jobs(self, status: Optional[str] = None, limit: int = 100) -> list:
        query = {}
        if status:
            query["status"] = status
        cursor = self.jobs.find(query).sort("created_at", -1).limit(limit)
        results = []
        for doc in cursor:
            doc["_id"] = str(doc["_id"])
            results.append(doc)
        return results

    # ── Metrics for dashboard ───────────────────────────
    def get_metrics(self) -> dict:
        pipeline_total = [
            {"$group": {
                "_id": None,
                "total": {"$sum": 1},
                "needs_review": {"$sum": {"$cond": [{"$eq": ["$status", "needs_review"]}, 1, 0]}},
                "classified": {"$sum": {"$cond": [{"$eq": ["$status", "classified"]}, 1, 0]}},
                "reviewed": {"$sum": {"$cond": [{"$eq": ["$status", "reviewed"]}, 1, 0]}},
            }},
        ]
        totals = list(self.jobs.aggregate(pipeline_total))
        totals = totals[0] if totals else {"total": 0, "needs_review": 0, "classified": 0, "reviewed": 0}
        totals.pop("_id", None)

        # HITL rate
        total = totals["total"] or 1
        totals["hitl_rate_pct"] = round((totals["needs_review"] + totals["reviewed"]) / total * 100, 1)

        # By doc type
        by_type = list(self.jobs.aggregate([
            {"$match": {"result": {"$ne": None}}},
            {"$group": {"_id": "$result.doc_type_label", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
        ]))

        # By sensitivity
        by_sens = list(self.jobs.aggregate([
            {"$match": {"result": {"$ne": None}}},
            {"$group": {"_id": "$result.sensitivity", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
        ]))

        # False positives
        false_pos = self.jobs.count_documents({"review.is_false_positive": True})

        # Average confidence
        avg_conf = list(self.jobs.aggregate([
            {"$match": {"result.confidence": {"$exists": True}}},
            {"$group": {"_id": None, "avg": {"$avg": "$result.confidence"}}},
        ]))
        avg_confidence = round(avg_conf[0]["avg"], 4) if avg_conf else 0

        # Top findings
        top_findings = list(self.jobs.aggregate([
            {"$match": {"result.findings": {"$exists": True, "$ne": []}}},
            {"$unwind": "$result.findings"},
            {"$group": {"_id": "$result.findings.rule_name", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 10},
        ]))

        return {
            "totals": totals,
            "by_doc_type": by_type,
            "by_sensitivity": by_sens,
            "false_positives": false_pos,
            "avg_confidence": avg_confidence,
            "top_findings": top_findings,
        }

    # ── Confusion matrix data ───────────────────────────
    def get_confusion_data(self) -> list:
        """Returns reviewed jobs where we can compare predicted vs human label."""
        return list(self.jobs.find(
            {"status": "reviewed", "review.approved_label": {"$ne": None}},
            {"result.doc_type_label": 1, "review.approved_label": 1, "_id": 0},
        ))
