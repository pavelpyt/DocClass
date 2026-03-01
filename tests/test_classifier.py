"""
Quick smoke test for the classification engine.
Run: python -m tests.test_classifier
"""

import json
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Config
from app.extractor import extract
from app.classifier import RuleEngine


def run_test(filepath: Path, engine: RuleEngine):
    print(f"\n{'='*60}")
    print(f"FILE: {filepath.name}")
    print(f"{'='*60}")

    extraction = extract(filepath)
    print(f"  Source type:  {extraction['source_type']}")
    print(f"  OCR used:     {extraction['ocr_used']}")
    print(f"  Characters:   {extraction['char_count']}")

    result = engine.classify(extraction["text"])
    print(f"\n  CLASSIFICATION:")
    print(f"    Type:         {result.doc_type_label} ({result.doc_type})")
    print(f"    Sensitivity:  {result.sensitivity}")
    print(f"    Confidence:   {result.confidence:.1%}")
    print(f"    Needs review: {result.needs_review}")

    if result.findings:
        print(f"\n  FINDINGS ({len(result.findings)}):")
        for f in result.findings:
            print(f"    [{f.severity.upper():8s}] {f.rule_id} {f.rule_name}: {f.matched_text}")

    if result.keyword_hits:
        print(f"\n  KEYWORD HITS:")
        for cat_id, hits in result.keyword_hits.items():
            for h in hits:
                print(f"    {cat_id}: \"{h['keyword']}\" x{h['count']}")

    print(f"\n  SIGNALS: {json.dumps(result.signals, indent=4)}")
    return result


def main():
    rules = Config.load_rules()
    engine = RuleEngine(rules, confidence_threshold=0.80)

    test_dir = Config.UPLOAD_DIR
    test_files = sorted(test_dir.glob("*"))

    if not test_files:
        print("No test files found in", test_dir)
        print("Create some test files first.")
        return

    results = []
    for fp in test_files:
        if fp.is_file():
            r = run_test(fp, engine)
            results.append((fp.name, r))

    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print(f"{'='*60}")
    print(f"{'File':<35s} {'Type':<20s} {'Sensitivity':<25s} {'Conf':>6s} {'Review':>7s} {'Finds':>6s}")
    print("-" * 100)
    for name, r in results:
        print(f"{name:<35s} {r.doc_type_label:<20s} {r.sensitivity:<25s} {r.confidence:>5.0%} {'YES' if r.needs_review else 'no':>7s} {len(r.findings):>6d}")


if __name__ == "__main__":
    main()
