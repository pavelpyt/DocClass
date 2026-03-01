import os
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/docclass")
    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CONFIDENCE_THRESHOLD = float(os.getenv("CONFIDENCE_THRESHOLD", "0.80"))
    TESSERACT_LANG = os.getenv("TESSERACT_LANG", "ces+eng")
    UPLOAD_DIR = BASE_DIR / "data" / "input"
    PROCESSED_DIR = BASE_DIR / "data" / "processed"
    RULES_PATH = BASE_DIR / "rules" / "rules_v1.json"
    MAX_FILE_SIZE_MB = 50
    ALLOWED_EXTENSIONS = {
        "pdf", "docx", "doc", "xlsx", "xls", "csv",
        "txt", "png", "jpg", "jpeg", "tiff", "bmp",
    }

    @classmethod
    def load_rules(cls) -> dict:
        with open(cls.RULES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)

    @classmethod
    def ensure_dirs(cls):
        cls.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        cls.PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
