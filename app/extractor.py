"""
Layer 1-2: Document ingestion, normalization, and text extraction.

Supports: PDF (text + OCR), DOCX, XLSX/CSV, plain text, images (OCR).
Outputs a unified dict: {text, metadata, source_type, ocr_used, pages}.
"""

import hashlib
import io
import logging
import mimetypes
from datetime import datetime, timezone
from pathlib import Path

import chardet
import magic
import pytesseract
from PIL import Image

logger = logging.getLogger(__name__)


def extract(filepath: Path, tesseract_lang: str = "ces+eng") -> dict:
    """Main entry point: extract text + metadata from any supported file."""
    mime = magic.from_file(str(filepath), mime=True)
    file_hash = _sha256(filepath)
    meta = {
        "filename": filepath.name,
        "mime_type": mime,
        "file_hash": file_hash,
        "file_size_bytes": filepath.stat().st_size,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }

    ext = filepath.suffix.lower().lstrip(".")
    text = ""
    ocr_used = False
    pages = []

    try:
        if ext == "pdf":
            text, pages, ocr_used = _extract_pdf(filepath, tesseract_lang)
        elif ext in ("docx", "doc"):
            text = _extract_docx(filepath)
        elif ext in ("xlsx", "xls"):
            text = _extract_xlsx(filepath)
        elif ext == "csv":
            text = _extract_csv(filepath)
        elif ext in ("txt", "md", "json", "xml", "html", "log"):
            text = _extract_text(filepath)
        elif ext in ("png", "jpg", "jpeg", "tiff", "bmp"):
            text = _extract_image_ocr(filepath, tesseract_lang)
            ocr_used = True
        else:
            text = _extract_text(filepath)
    except Exception as e:
        logger.error("Extraction failed for %s: %s", filepath.name, e)
        meta["extraction_error"] = str(e)

    return {
        "text": text.strip(),
        "metadata": meta,
        "source_type": ext,
        "ocr_used": ocr_used,
        "pages": pages,
        "char_count": len(text),
    }


# ── PDF ─────────────────────────────────────────────────
def _extract_pdf(filepath: Path, lang: str) -> tuple[str, list, bool]:
    from PyPDF2 import PdfReader

    reader = PdfReader(str(filepath))
    all_text = []
    pages = []
    ocr_used = False

    for i, page in enumerate(reader.pages):
        page_text = page.extract_text() or ""
        pages.append({"page": i + 1, "chars": len(page_text)})
        all_text.append(page_text)

    combined = "\n".join(all_text)

    # If very little text extracted, fall back to OCR
    if len(combined.strip()) < 50:
        logger.info("PDF has little text (%d chars), attempting OCR", len(combined))
        try:
            from pdf2image import convert_from_path

            images = convert_from_path(str(filepath), dpi=200)
            ocr_parts = []
            for img in images:
                ocr_parts.append(pytesseract.image_to_string(img, lang=lang))
            combined = "\n".join(ocr_parts)
            ocr_used = True
        except Exception as e:
            logger.warning("OCR fallback failed: %s", e)

    return combined, pages, ocr_used


# ── DOCX ────────────────────────────────────────────────
def _extract_docx(filepath: Path) -> str:
    from docx import Document

    doc = Document(str(filepath))
    parts = []
    for para in doc.paragraphs:
        parts.append(para.text)
    for table in doc.tables:
        for row in table.rows:
            parts.append("\t".join(cell.text for cell in row.cells))
    return "\n".join(parts)


# ── XLSX ────────────────────────────────────────────────
def _extract_xlsx(filepath: Path) -> str:
    from openpyxl import load_workbook

    wb = load_workbook(str(filepath), data_only=True)
    parts = []
    for sheet in wb.worksheets:
        for row in sheet.iter_rows(values_only=True):
            parts.append("\t".join(str(c) if c is not None else "" for c in row))
    return "\n".join(parts)


# ── CSV ─────────────────────────────────────────────────
def _extract_csv(filepath: Path) -> str:
    raw = filepath.read_bytes()
    enc = chardet.detect(raw)["encoding"] or "utf-8"
    return raw.decode(enc, errors="replace")


# ── Plain text ──────────────────────────────────────────
def _extract_text(filepath: Path) -> str:
    raw = filepath.read_bytes()
    enc = chardet.detect(raw)["encoding"] or "utf-8"
    return raw.decode(enc, errors="replace")


# ── Image OCR ──────────────────────────────────────────
def _extract_image_ocr(filepath: Path, lang: str) -> str:
    img = Image.open(filepath)

    # Preprocess for better OCR on documents with complex backgrounds
    # (ID cards, passports, watermarked docs)
    img_gray = img.convert("L")

    # Try multiple strategies and pick the one that extracts most text
    strategies = [
        # 1. Grayscale with sparse text mode (good for ID cards)
        (img_gray, "--psm 11"),
        # 2. Grayscale with default segmentation
        (img_gray, "--psm 3"),
        # 3. Binarized (threshold) to cut through background noise
        (_binarize(img_gray, threshold=140), "--psm 11"),
        (_binarize(img_gray, threshold=180), "--psm 11"),
    ]

    best_text = ""
    for proc_img, config in strategies:
        try:
            text = pytesseract.image_to_string(proc_img, lang=lang, config=config)
            if len(text.strip()) > len(best_text.strip()):
                best_text = text
        except Exception as e:
            logger.debug("OCR strategy failed (%s): %s", config, e)
            continue

    return best_text


def _binarize(img_gray: "Image.Image", threshold: int = 150) -> "Image.Image":
    """Simple threshold binarization to remove background noise."""
    return img_gray.point(lambda x: 255 if x > threshold else 0, "1")


# ── Utility ────────────────────────────────────────────
def _sha256(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()
