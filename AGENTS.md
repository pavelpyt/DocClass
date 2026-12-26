# Document classification and data loss prevention

[`app/classifier.py`](app/classifier.py) · [`rules`](rules) · [`tests/test_classifier.py`](tests/test_classifier.py)

## Verification

```sh
python -m tests.test_classifier
```

Install requirements.txt first. Test a synthetic positive and a near miss. Confirm both the label and the matching rule. Keep raw documents out of logs.

Optional skill `security-best-practices`. Report what you ran, the result and any checks still pending.
