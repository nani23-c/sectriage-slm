"""Repair an Adaption export into a clean triage dataset, then split it.

Fixes: persona text wrapped around the input JSON, extra output keys, finding_type
spelling variants, is_exploitable that contradicts priority, over-represented CVEs.
Drops: rows with no input JSON, invalid output, invented remediation versions,
unverifiable CVE IDs (2025+), unmasked secrets, duplicates.

Usage: python clean_dataset.py appsec_context_triage.json --test 200 --cap 40
"""
import argparse, json, random, re
from collections import Counter, defaultdict
from common import EXPLOITABLE, OUTPUT_KEYS, PRIORITIES, load_rows, parse_output_strict
from validate_dataset import check_row

FT_MAP = {"kubernetes_misconfiguration": "misconfiguration", "kubernetes": "misconfiguration", "kubernetes_config": "misconfiguration",
          "infrastructure_misconfiguration": "misconfiguration", "infrastructure": "misconfiguration",
          "secret_detection": "secret", "container_image_vulnerability": "container_image",
          "container_vulnerability": "container_image", "container": "container_image",
          "vulnerable_dependency": "dependency",
          "dependency_vulnerability": "dependency", "vulnerability": "dependency"}
DEC = json.JSONDecoder()


def extract_input(raw):
    if isinstance(raw, dict):
        return raw
    i = raw.find("{")
    while i != -1:
        try:
            obj, _ = DEC.raw_decode(raw[i:])
            if isinstance(obj, dict) and ("scanner" in obj or "finding_type" in obj):
                return obj
        except json.JSONDecodeError:
            pass
        i = raw.find("{", i + 1)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--test", type=int, default=200)
    ap.add_argument("--cap", type=int, default=40, help="max rows per CVE")
    ap.add_argument("--max-cve-year", type=int, default=2024)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    rng = random.Random(a.seed)

    rows = load_rows(a.path)
    fixed, dropped = Counter(), Counter()
    kept, seen = [], set()
    for r in rows:
        raw_in = r["input"]
        inp = extract_input(raw_in)
        if inp is None:
            dropped["no input JSON"] += 1; continue
        if isinstance(raw_in, str) and not raw_in.lstrip().startswith("{"):
            fixed["removed text wrapped around input"] += 1
        ft = inp.get("finding_type")
        if ft in FT_MAP:
            inp["finding_type"] = FT_MAP[ft]; fixed["normalized finding_type"] += 1

        out, err = parse_output_strict(r["output"])
        if err:
            dropped[f"output {err}"] += 1; continue
        if not all(k in out for k in OUTPUT_KEYS):
            dropped["output missing keys"] += 1; continue
        if list(out) != OUTPUT_KEYS:
            out = {k: out[k] for k in OUTPUT_KEYS}; fixed["removed extra output keys"] += 1
        if out["priority"] not in PRIORITIES:
            dropped["bad priority"] += 1; continue
        if isinstance(out["is_exploitable"], bool) and out["is_exploitable"] != EXPLOITABLE[out["priority"]]:
            out["is_exploitable"] = EXPLOITABLE[out["priority"]]; fixed["is_exploitable set to match priority"] += 1

        cve = str(inp.get("cve_id") or "")
        m = re.match(r"CVE-(\d{4})-", cve)
        if m and int(m.group(1)) > a.max_cve_year:
            dropped[f"unverifiable CVE year > {a.max_cve_year}"] += 1; continue

        errs, _ = check_row(inp, out, strict_anchors=False)
        errs = [e for e in errs if "anchor" not in e]
        if errs:
            for e in errs:
                dropped[re.sub(r"CVE-\d+-\d+|\d[\w.+~-]*", "#", e)] += 1
            continue
        key = json.dumps(inp, sort_keys=True)
        if key in seen:
            dropped["duplicate input"] += 1; continue
        seen.add(key)
        kept.append({"input": inp, "output": out})

    # cap over-represented CVEs, keeping as many different priorities as possible
    by_cve = defaultdict(list)
    for r in kept:
        by_cve[r["input"].get("cve_id")].append(r)
    capped = []
    for cve, items in by_cve.items():
        if not cve or len(items) <= a.cap:
            capped += items; continue
        rng.shuffle(items)
        buckets = defaultdict(list)
        for it in items: buckets[it["output"]["priority"]].append(it)
        chosen = []
        while len(chosen) < a.cap:
            for p in list(buckets):
                if buckets[p] and len(chosen) < a.cap: chosen.append(buckets[p].pop())
        dropped[f"over cap of {a.cap} rows per CVE"] += len(items) - len(chosen)
        capped += chosen
    kept = capped

    print(f"Rows in: {len(rows)}   kept: {len(kept)}   dropped: {len(rows) - len(kept)}")
    print("\nRepaired:"); [print(f"  {v:5d}  {k}") for k, v in fixed.most_common()]
    print("\nDropped:"); [print(f"  {v:5d}  {k}") for k, v in dropped.most_common()]

    pr = Counter(r["output"]["priority"] for r in kept)
    print("\nPriorities:", {p: pr.get(p, 0) for p in PRIORITIES})
    cross = defaultdict(Counter)
    for r in kept: cross[r["input"].get("finding_type")][r["output"]["priority"]] += 1
    print(f"\n  {'finding_type':18}" + "".join(f"{p[:8]:>10}" for p in PRIORITIES) + "     total")
    for t, c in sorted(cross.items(), key=lambda x: -sum(x[1].values())):
        print(f"  {str(t):18}" + "".join(f"{c.get(p, 0):>10}" for p in PRIORITIES) + f"{sum(c.values()):>10}")
    contrast = sum(1 for r in kept if (r["input"].get("cvss_score") or 0) >= 7.0
                   and r["output"]["priority"] in ("Low", "False-Positive"))
    print(f"\nContrast rows (CVSS >= 7.0 but Low/FP): {contrast}")
    print("Distinct CVEs:", len([c for c in by_cve if c]))
    print("Top CVEs after cap:", Counter(r["input"].get("cve_id") for r in kept if r["input"].get("cve_id")).most_common(5))

    # stratified split
    groups = defaultdict(list)
    for r in kept: groups[r["output"]["priority"]].append(r)
    train, test = [], []
    for p, items in groups.items():
        rng.shuffle(items)
        k = round(a.test * len(items) / len(kept))
        test += items[:k]; train += items[k:]
    rng.shuffle(train); rng.shuffle(test)

    def write(name, data):
        with open(name, "w") as f:
            for r in data:
                f.write(json.dumps({"prompt": json.dumps(r["input"]), "completion": json.dumps(r["output"])}) + "\n")
    write("clean_all.jsonl", kept); write("train.jsonl", train); write("test.jsonl", test)
    print(f"\nWrote clean_all.jsonl ({len(kept)}), train.jsonl ({len(train)}), test.jsonl ({len(test)})")


if __name__ == "__main__":
    main()
