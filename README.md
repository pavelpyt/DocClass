# DocClass MVP — Document Classification & DLP

> **Proof of Concept** — A rule-based document classification system with integrated Data Loss Prevention (DLP). This is an MVP I built to explore the problem space. Still a work in progress.

## What it does

Upload a document (PDF, DOCX, image, spreadsheet, etc.) and the system will:

1. **Extract text** — directly from PDF/DOCX/XLSX/CSV/TXT, or via OCR (Tesseract) for scans and images
2. **Scan for sensitive data** — credentials, API keys, PII (Czech birth numbers, IBANs, emails, phone numbers, credit cards)
3. **Classify the document** — into one of 7 types (Contract, Invoice, Policy, HR, Technical Doc, Correspondence, Blueprint)
4. **Assign sensitivity** — PUBLIC / INTERNAL / CONFIDENTIAL / STRICTLY CONFIDENTIAL based on findings
5. **Route for review** — low-confidence results go to a human-in-the-loop (HITL) review queue

```
UPLOAD → TEXT EXTRACTION → RULE ENGINE (DLP + Classification) → DECISION → AUDIT STORE
                                                                  ↓
                                                    Auto-classify or Human Review
```
<img width="3440" height="1440" alt="Snímek obrazovky 2026-03-01 v 20 01 30" src="https://github.com/user-attachments/assets/618645a4-1910-466b-8af9-368fc1128973" />
<img width="3440" height="1440" alt="Snímek obrazovky 2026-03-01 v 20 01 41" src="https://github.com/user-attachments/assets/d6fbca32-f4ed-4305-bf14-2b0d3001ac8a" />
<img width="3440" height="1440" alt="Snímek obrazovky 2026-03-01 v 20 02 05" src="https://github.com/user-attachments/assets/2c07a9e2-0134-41c5-b399-67e138324949" />
<img width="3440" height="1440" alt="Snímek obrazovky 2026-03-01 v 20 01 57" src="https://github.com/user-attachments/assets/1d4d680b-db76-45de-a610-b8e8ff0dbe60" />

## Quick Start

```bash
git clone <repo-url> && cd docclass-mvp
docker compose up --build
```

Open **http://localhost:5001** in your browser.

### Without Docker

```bash
# Start MongoDB and Redis
docker run -d --name mongo -p 27017:27017 mongo:7
docker run -d --name redis -p 6379:6379 redis:7-alpine

# Install deps
pip install -r requirements.txt

# Run smoke test
python -m tests.test_classifier

# Run the app
python -m app.main
```

## Tech Stack

- **Flask** — web UI + REST API
- **MongoDB** — audit trail and job storage
- **Redis + RQ** — async job queue
- **Tesseract OCR** — Czech + English
- **Docker Compose** — full stack in one command

## Project Structure

```
├── docker-compose.yml        # Full stack: app + mongo + redis + worker
├── Dockerfile                # Python 3.11 + Tesseract OCR
├── requirements.txt
├── app/
│   ├── main.py               # Flask routes (web UI + REST API)
│   ├── config.py             # Configuration & env vars
│   ├── extractor.py          # Document ingestion + text extraction
│   ├── classifier.py         # Rule engine + confidence scoring
│   ├── audit.py              # Audit trail + metrics (MongoDB)
│   ├── policy_store.py       # Policy versioning & CRUD
│   ├── worker.py             # Async job processor (Redis Queue)
│   └── templates/            # Jinja2 templates (dashboard, upload, jobs, admin)
├── rules/
│   └── rules_v1.json         # Classification rules + DLP patterns (versioned)
├── tests/
│   └── test_classifier.py    # Smoke test
└── data/
    ├── input/                # Uploaded documents
    └── processed/            # Post-processing artifacts
```

## Web UI

| Page | URL | What it does |
|------|-----|-------------|
| Dashboard | `/` | Metrics, charts by type/sensitivity, top triggered rules |
| Upload | `/upload` | Drag-and-drop file upload with instant classification |
| Jobs | `/jobs` | Filterable list of all classification jobs |
| Job Detail | `/jobs/<id>` | Full result with confidence bar, findings, HITL review form |
| Review Queue | `/jobs?status=needs_review` | Documents awaiting human review |
| Admin | `/admin` | Manage categories, DLP patterns, thresholds, whitelist |

## REST API

```bash
# Upload & classify
curl -X POST http://localhost:5001/api/upload -F "file=@document.pdf"

# Get metrics
curl http://localhost:5001/api/metrics

# List jobs
curl http://localhost:5001/api/jobs?status=needs_review&limit=50
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `MONGO_URI` | `mongodb://mongo:27017/docclass` | MongoDB connection |
| `REDIS_URL` | `redis://redis:6379/0` | Redis for job queue |
| `CONFIDENCE_THRESHOLD` | `0.80` | Global fallback threshold |
| `TESSERACT_LANG` | `ces+eng` | OCR languages |

## Status

This is a **proof of concept / MVP**. Current state:

- Rule-based only (no ML/AI yet — that's the planned next step)
- Static classification rules (admin UI allows editing)
- Czech + English support for both DLP patterns and document keywords
- Works well for the document types it was designed for

Possible future directions: sentence embeddings, LLM-based classification for edge cases, live API integrations.

## License

MIT
