"""Score model predictions against the held-out test set.

Quality metrics use the first JSON object in each reply (same rule for every model);
strict validity is reported separately.

Usage:
  python evaluate.py test.jsonl preds_base.jsonl preds_tuned.jsonl
Each predictions file has one JSON line per test row, in the same order: {"raw": "<model text>"}
"""
import argparse, json
from common import EXPLOITABLE, OUTPUT_KEYS, PRIORITIES, VERSION_RE, as_obj, load_rows, parse_output_strict, parse_output_lenient


def score(gold_rows, preds):
    n = len(gold_rows)
    valid = correct = 0
    tp = fp = fn = 0
    ver_ok = ver_total = invented = 0
    per_class = {p: [0, 0, 0] for p in PRIORITIES}  # tp, fp, fn
    strict_ok = 0
    for g, raw in zip(gold_rows, preds):
        gin, gout = as_obj(g["input"]), as_obj(g["output"])
        sobj, serr = parse_output_strict(raw)
        if serr is None and list(sobj) == OUTPUT_KEYS and sobj.get("priority") in PRIORITIES \
                and isinstance(sobj.get("is_exploitable"), bool):
            strict_ok += 1
        out, err = parse_output_lenient(raw)
        ok = err is None and all(k in out for k in OUTPUT_KEYS) and out.get("priority") in PRIORITIES \
            and isinstance(out.get("is_exploitable"), bool)
        if ok: valid += 1
        pp = out.get("priority") if ok else None
        gp = gout["priority"]
        if pp == gp:
            correct += 1; per_class[gp][0] += 1
        else:
            per_class[gp][2] += 1
            if pp in per_class: per_class[pp][1] += 1
        pe = out.get("is_exploitable") if ok else None
        ge = gout["is_exploitable"]
        if pe is True and ge: tp += 1
        elif pe is True and not ge: fp += 1
        elif ge and pe is not True: fn += 1
        fixed = gin.get("fixed_in")
        if fixed and gp != "False-Positive":
            ver_total += 1
            rem = str(out.get("remediation", "")) if ok else ""
            if fixed in rem: ver_ok += 1
            allowed = {fixed, gin.get("current_version") or ""}
            if any(v.rstrip(".,;)") not in allowed and not any(a and (a.startswith(v) or v.startswith(a)) for a in allowed)
                   for v in VERSION_RE.findall(rem)):
                invented += 1
    f1 = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
    macro = []
    for t, f, m in per_class.values():
        macro.append(2 * t / (2 * t + f + m) if t else 0.0)
    return {
        "Valid JSON, strict (whole reply is JSON)": f"{strict_ok/n:.1%}",
        "Valid JSON, extracted (first JSON object)": f"{valid/n:.1%}",
        "Priority accuracy": f"{correct/n:.1%}",
        "Priority macro-F1": f"{sum(macro)/len(macro):.3f}",
        "Exploitability F1": f"{f1:.3f}",
        "Remediation uses correct fixed_in": f"{ver_ok/max(ver_total,1):.1%}",
        "Remediation with invented version": f"{invented/max(ver_total,1):.1%}",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("test")
    ap.add_argument("preds", nargs="+")
    a = ap.parse_args()
    gold = load_rows(a.test)
    results = {}
    for p in a.preds:
        lines = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
        preds = [l["raw"] if isinstance(l, dict) else l for l in lines]
        if len(preds) != len(gold):
            raise SystemExit(f"{p}: {len(preds)} predictions for {len(gold)} test rows")
        results[p] = score(gold, preds)
    names = list(results)
    print("| Metric | " + " | ".join(names) + " |")
    print("| :--- |" + " :---: |" * len(names))
    for metric in next(iter(results.values())):
        print(f"| {metric} | " + " | ".join(results[n][metric] for n in names) + " |")


if __name__ == "__main__":
    main()
