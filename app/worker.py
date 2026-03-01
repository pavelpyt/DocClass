"""
Background worker: processes documents from the Redis queue.
Runs extraction → classification → audit store update.
"""

import logging
import sys
from pathlib import Path

from redis import Redis
from rq import Worker, Queue

from app.config import Config
from app.extractor import extract
from app.classifier import RuleEngine
from app.audit import AuditStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("worker")


def process_document(job_id: str, filepath: str):
    """Called by RQ worker to process a single document."""
    logger.info("Processing job %s: %s", job_id, filepath)

    config = Config()
    audit = AuditStore(config.MONGO_URI)
    rules = config.load_rules()
    engine = RuleEngine(rules, config.CONFIDENCE_THRESHOLD)

    path = Path(filepath)
    if not path.exists():
        logger.error("File not found: %s", filepath)
        return

    # Step 1: Extract
    extraction = extract(path, config.TESSERACT_LANG)
    audit.update_extraction(job_id, {
        "source_type": extraction["source_type"],
        "ocr_used": extraction["ocr_used"],
        "char_count": extraction["char_count"],
        "metadata": extraction["metadata"],
    })

    # Step 2: Classify
    result = engine.classify(extraction["text"])
    audit.update_result(job_id, result.to_dict())

    logger.info(
        "Job %s complete: type=%s sensitivity=%s confidence=%.2f review=%s",
        job_id, result.doc_type_label, result.sensitivity,
        result.confidence, result.needs_review,
    )


if __name__ == "__main__":
    redis_conn = Redis.from_url(Config.REDIS_URL)
    queues = [Queue("default", connection=redis_conn)]
    worker = Worker(queues, connection=redis_conn)
    logger.info("Worker started, listening on 'default' queue")
    worker.work()
