"""
DocClass MVP — Flask application.

Routes:
  GET  /                        → Dashboard
  GET  /upload                  → Upload form
  POST /upload                  → Submit document
  GET  /jobs                    → Job list (filterable)
  GET  /jobs/<id>               → Job detail + review form
  POST /jobs/<id>/review        → Submit HITL review
  GET  /admin                   → Admin panel (policy editor)
  GET  /admin/categories        → Manage doc type categories
  POST /admin/categories/save   → Create/update category
  POST /admin/categories/delete → Delete category
  GET  /admin/patterns          → Manage DLP detection patterns
  POST /admin/patterns/save     → Create/update pattern
  POST /admin/patterns/delete   → Delete pattern
  GET  /admin/thresholds        → Manage sensitivity thresholds
  POST /admin/thresholds/save   → Update thresholds
  GET  /admin/whitelist         → Manage false-positive whitelist
  POST /admin/whitelist/add     → Add whitelist entry
  POST /admin/whitelist/delete  → Remove whitelist entry
  GET  /admin/changelog         → View policy change history
  GET  /admin/export            → Download current policy as JSON
  GET  /api/metrics             → JSON metrics
  GET  /api/jobs                → JSON job list
  POST /api/upload              → Programmatic upload
"""

import logging
import os
from pathlib import Path

from flask import (Flask, request, jsonify, render_template,
                   redirect, url_for, flash, Response)
from redis import Redis
from rq import Queue
from werkzeug.utils import secure_filename

from app.config import Config
from app.audit import AuditStore
from app.policy_store import PolicyStore
from app.extractor import extract, _sha256
from app.classifier import RuleEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")
logger = logging.getLogger("app")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.urandom(24)

Config.ensure_dirs()
audit = AuditStore(Config.MONGO_URI)
policy = PolicyStore(Config.MONGO_URI)
redis_conn = Redis.from_url(Config.REDIS_URL)
queue = Queue("default", connection=redis_conn)

# Seed DB from JSON on first run, then always load from DB
_json_rules = Config.load_rules()
policy.seed_from_json(_json_rules, author="system")

# Build engine from DB-backed policy
engine: RuleEngine = None  # type: ignore


def _reload_engine():
    """Rebuild the RuleEngine from current DB policy. Call after any policy change."""
    global engine
    rules_dict = policy.build_rules_dict()
    engine = RuleEngine(rules_dict, Config.CONFIDENCE_THRESHOLD)
    logger.info("RuleEngine reloaded from policy DB")


_reload_engine()


def _allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in Config.ALLOWED_EXTENSIONS


# ═══════════════════════════════════════════════════════════
# PAGES (existing)
# ═══════════════════════════════════════════════════════════

@app.route("/")
def dashboard():
    metrics = audit.get_metrics()
    return render_template("dashboard.html", metrics=metrics)


@app.route("/upload", methods=["GET"])
def upload_page():
    return render_template("upload.html")


@app.route("/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        flash("No file selected.", "error")
        return redirect(url_for("upload_page"))

    f = request.files["file"]
    if f.filename == "":
        flash("No file selected.", "error")
        return redirect(url_for("upload_page"))

    if not _allowed_file(f.filename):
        flash(f"Unsupported file type. Allowed: {', '.join(sorted(Config.ALLOWED_EXTENSIONS))}", "error")
        return redirect(url_for("upload_page"))

    filename = secure_filename(f.filename)
    filepath = Config.UPLOAD_DIR / filename
    f.save(str(filepath))

    file_hash = _sha256(filepath)
    job_id = audit.create_job(filename, file_hash)

    try:
        extraction = extract(filepath, Config.TESSERACT_LANG)
        audit.update_extraction(job_id, {
            "source_type": extraction["source_type"],
            "ocr_used": extraction["ocr_used"],
            "char_count": extraction["char_count"],
            "metadata": extraction["metadata"],
        })
        result = engine.classify(extraction["text"])
        audit.update_result(job_id, result.to_dict())
        flash(f"Document classified: {result.doc_type_label} ({result.sensitivity})", "success")
    except Exception as e:
        logger.error("Processing failed: %s", e)
        flash(f"Processing error: {e}", "error")

    return redirect(url_for("job_detail", job_id=job_id))


@app.route("/jobs/<job_id>/reclassify", methods=["POST"])
def reclassify(job_id: str):
    """Re-run extraction + classification on an existing job with current rules."""
    job = audit.get_job(job_id)
    if not job:
        flash("Job not found.", "error")
        return redirect(url_for("job_list"))

    filename = job.get("filename", "")
    filepath = Config.UPLOAD_DIR / filename
    if not filepath.exists():
        flash(f"Source file '{filename}' no longer exists on disk.", "error")
        return redirect(url_for("job_detail", job_id=job_id))

    try:
        extraction = extract(filepath, Config.TESSERACT_LANG)
        audit.update_extraction(job_id, {
            "source_type": extraction["source_type"],
            "ocr_used": extraction["ocr_used"],
            "char_count": extraction["char_count"],
            "metadata": extraction["metadata"],
        })
        result = engine.classify(extraction["text"])
        audit.update_result(job_id, result.to_dict())
        flash(f"Re-classified: {result.doc_type_label} ({result.sensitivity})", "success")
    except Exception as e:
        logger.error("Re-classification failed: %s", e)
        flash(f"Re-classification error: {e}", "error")

    return redirect(url_for("job_detail", job_id=job_id))


@app.route("/jobs")
def job_list():
    status_filter = request.args.get("status")
    jobs = audit.list_jobs(status=status_filter, limit=200)
    return render_template("jobs.html", jobs=jobs, current_status=status_filter)


@app.route("/jobs/<job_id>")
def job_detail(job_id: str):
    job = audit.get_job(job_id)
    if not job:
        flash("Job not found.", "error")
        return redirect(url_for("job_list"))
    # Pull live categories/sensitivities from DB for the review dropdowns
    categories = [c["label"] for c in policy.list_categories() if c.get("enabled", True)]
    sensitivities = [s["level"] for s in policy.list_sensitivity_levels()]
    return render_template("job_detail.html", job=job, categories=categories, sensitivities=sensitivities)


@app.route("/jobs/<job_id>/review", methods=["POST"])
def submit_review(job_id: str):
    reviewer = request.form.get("reviewer", "anonymous")
    approved_label = request.form.get("approved_label") or None
    approved_sensitivity = request.form.get("approved_sensitivity") or None
    is_false_positive = request.form.get("is_false_positive") == "on"
    notes = request.form.get("notes", "")

    audit.submit_review(
        job_id, reviewer=reviewer,
        approved_label=approved_label,
        approved_sensitivity=approved_sensitivity,
        is_false_positive=is_false_positive,
        notes=notes,
    )
    flash("Review submitted successfully.", "success")
    return redirect(url_for("job_detail", job_id=job_id))


# ═══════════════════════════════════════════════════════════
# ADMIN — Policy Management
# ═══════════════════════════════════════════════════════════

@app.route("/admin")
def admin_index():
    cats = policy.list_categories()
    patterns = policy.list_patterns()
    levels = policy.list_sensitivity_levels()
    whitelist = policy.list_whitelist()
    changelog = policy.list_changelog(limit=20)
    return render_template("admin.html",
                           categories=cats, patterns=patterns,
                           levels=levels, whitelist=whitelist,
                           changelog=changelog)


# ── Categories ──────────────────────────────────────────

@app.route("/admin/categories")
def admin_categories():
    cats = policy.list_categories()
    edit_id = request.args.get("edit")
    edit_cat = policy.get_category(edit_id) if edit_id else None
    return render_template("admin_categories.html", categories=cats, edit_cat=edit_cat)


@app.route("/admin/categories/save", methods=["POST"])
def admin_category_save():
    cat_id = request.form.get("cat_id", "").strip().upper()
    label = request.form.get("label", "").strip()
    label_cs = request.form.get("label_cs", "").strip()
    keywords_raw = request.form.get("keywords", "")
    weight = float(request.form.get("weight", "1.0"))
    enabled = request.form.get("enabled") == "on"
    author = request.form.get("author", "admin").strip()

    if not cat_id or not label:
        flash("Category ID and Label are required.", "error")
        return redirect(url_for("admin_categories"))

    # Parse keywords: one per line or comma-separated
    keywords = [k.strip() for k in keywords_raw.replace("\n", ",").split(",") if k.strip()]

    policy.upsert_category(cat_id, label, label_cs, keywords, weight, enabled, author)
    _reload_engine()
    flash(f"Category '{label}' saved. Engine reloaded.", "success")
    return redirect(url_for("admin_categories"))


@app.route("/admin/categories/delete", methods=["POST"])
def admin_category_delete():
    cat_id = request.form.get("cat_id")
    author = request.form.get("author", "admin")
    if cat_id:
        policy.delete_category(cat_id, author)
        _reload_engine()
        flash(f"Category '{cat_id}' deleted.", "success")
    return redirect(url_for("admin_categories"))


# ── DLP Patterns ────────────────────────────────────────

@app.route("/admin/patterns")
def admin_patterns():
    patterns = policy.list_patterns()
    edit_id = request.args.get("edit")
    edit_pat = policy.get_pattern(edit_id) if edit_id else None
    return render_template("admin_patterns.html", patterns=patterns, edit_pat=edit_pat)


@app.route("/admin/patterns/save", methods=["POST"])
def admin_pattern_save():
    rule_id = request.form.get("rule_id", "").strip().upper()
    name = request.form.get("name", "").strip()
    group = request.form.get("group", "credentials")
    regex = request.form.get("regex", "").strip()
    severity = request.form.get("severity", "medium")
    enabled = request.form.get("enabled") == "on"
    author = request.form.get("author", "admin").strip()

    if not rule_id or not name or not regex:
        flash("Rule ID, Name, and Regex are required.", "error")
        return redirect(url_for("admin_patterns"))

    try:
        policy.upsert_pattern(rule_id, name, group, regex, severity, enabled, author)
        _reload_engine()
        flash(f"Pattern '{name}' saved. Engine reloaded.", "success")
    except ValueError as e:
        flash(f"Error: {e}", "error")

    return redirect(url_for("admin_patterns"))


@app.route("/admin/patterns/delete", methods=["POST"])
def admin_pattern_delete():
    rule_id = request.form.get("rule_id")
    author = request.form.get("author", "admin")
    if rule_id:
        policy.delete_pattern(rule_id, author)
        _reload_engine()
        flash(f"Pattern '{rule_id}' deleted.", "success")
    return redirect(url_for("admin_patterns"))


# ── Thresholds ──────────────────────────────────────────

@app.route("/admin/thresholds")
def admin_thresholds():
    levels = policy.list_sensitivity_levels()
    return render_template("admin_thresholds.html", levels=levels)


@app.route("/admin/thresholds/save", methods=["POST"])
def admin_threshold_save():
    author = request.form.get("author", "admin").strip()
    levels = policy.list_sensitivity_levels()
    for lev in levels:
        key = f"threshold_{lev['level']}"
        val = request.form.get(key)
        if val is not None:
            try:
                policy.update_threshold(lev["level"], float(val), author)
            except ValueError as e:
                flash(f"Error for {lev['level']}: {e}", "error")
    _reload_engine()
    flash("Thresholds updated. Engine reloaded.", "success")
    return redirect(url_for("admin_thresholds"))


# ── Whitelist ───────────────────────────────────────────

@app.route("/admin/whitelist")
def admin_whitelist():
    whitelist = policy.list_whitelist()
    return render_template("admin_whitelist.html", whitelist=whitelist)


@app.route("/admin/whitelist/add", methods=["POST"])
def admin_whitelist_add():
    value = request.form.get("value", "").strip()
    author = request.form.get("author", "admin").strip()
    if value:
        policy.add_whitelist(value, author)
        _reload_engine()
        flash(f"'{value}' added to whitelist.", "success")
    return redirect(url_for("admin_whitelist"))


@app.route("/admin/whitelist/delete", methods=["POST"])
def admin_whitelist_delete():
    value = request.form.get("value")
    author = request.form.get("author", "admin")
    if value:
        policy.remove_whitelist(value, author)
        _reload_engine()
        flash(f"'{value}' removed from whitelist.", "success")
    return redirect(url_for("admin_whitelist"))


# ── Changelog ───────────────────────────────────────────

@app.route("/admin/changelog")
def admin_changelog():
    changelog = policy.list_changelog(limit=100)
    return render_template("admin_changelog.html", changelog=changelog)


# ── Export ──────────────────────────────────────────────

@app.route("/admin/export")
def admin_export():
    data = policy.export_json()
    return Response(
        data,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=policy_export.json"},
    )


# ═══════════════════════════════════════════════════════════
# API
# ═══════════════════════════════════════════════════════════

@app.route("/api/metrics")
def api_metrics():
    return jsonify(audit.get_metrics())


@app.route("/api/jobs")
def api_jobs():
    status = request.args.get("status")
    limit = int(request.args.get("limit", 100))
    jobs = audit.list_jobs(status=status, limit=limit)
    return jsonify(jobs)


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    f = request.files["file"]
    if not _allowed_file(f.filename):
        return jsonify({"error": "Unsupported file type"}), 400

    filename = secure_filename(f.filename)
    filepath = Config.UPLOAD_DIR / filename
    f.save(str(filepath))

    file_hash = _sha256(filepath)
    job_id = audit.create_job(filename, file_hash)

    extraction = extract(filepath, Config.TESSERACT_LANG)
    audit.update_extraction(job_id, {
        "source_type": extraction["source_type"],
        "ocr_used": extraction["ocr_used"],
        "char_count": extraction["char_count"],
        "metadata": extraction["metadata"],
    })

    result = engine.classify(extraction["text"])
    audit.update_result(job_id, result.to_dict())

    return jsonify({
        "job_id": job_id,
        "filename": filename,
        "classification": result.to_dict(),
    })


@app.route("/api/policy")
def api_policy():
    """Return current active policy as JSON."""
    return jsonify(policy.build_rules_dict())


# ═══════════════════════════════════════════════════════════
# RUN
# ═══════════════════════════════════════════════════════════

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
