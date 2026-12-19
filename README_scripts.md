# SecTriage-SLM scripts

1. `python validate_dataset.py appsec_context_triage.jsonl --split 200`
   Checks every row (strict JSON, key order, priority/is_exploitable match, CVE anchors, no invented versions, masked secrets, duplicates), prints the label balance, and writes `train.jsonl` + `test.jsonl` (200 held-out rows, stratified by priority).
2. `python predict_hf.py <base-model-id> test.jsonl preds_base.jsonl`
   `python predict_hf.py <your-tuned-model-id> test.jsonl preds_tuned.jsonl`
3. `python evaluate.py test.jsonl preds_base.jsonl preds_tuned.jsonl`
   Prints a Markdown table to paste into the model card.

Both models get the same system prompt (`common.py`), so the comparison is fair.
