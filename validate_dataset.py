"""Check an Adaption-generated triage dataset and split it into train/test.

Usage:
  python validate_dataset.py appsec_context_triage.jsonl            # report only
  python validate_dataset.py appsec_context_triage.jsonl --split 200 # also write train/test files
"""
import argparse, json, random, re
from collections import Counter, defaultdict
from common import (ANCHORS, EXPLOITABLE, OUTPUT_KEYS, PRIORITIES, VERSION_RE,
                    as_obj, load_rows, parse_output_strict)

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"ghp_[A-Za-z0-9]{36}"),
    re.compile(r"sk_live_[A-Za-z0-9]{20,}"), re.compile(r"xox[bp]-[A-Za-z0-9-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/]{40,}"),
]
ALLOWED_FAKE = {"AKIAIOSFODNN7EXAMPLE"}


def check_row(inp, out, strict_anchors=True):
    """Return (hard_errors, warnings) for one row."""
    errs, warns = [], []
    if list(out) != OUTPUT_KEYS:
        errs.append(f"keys {list(out)}")
    pr = out.get("priority")
    if pr not in PRIORITIES:
        errs.append(f"bad priority {pr!r}")
    ex = out.get("is_exploitable")
    if not isinstance(ex, bool):
        errs.append("is_exploitable not boolean")
    elif pr in EXPLOITABLE and ex != EXPLOITABLE[pr]:
        errs.append(f"is_exploitable={ex} contradicts {pr}")

    rat, rem, title = (str(out.get(k, "")) for k in ("rationale", "remediation", "pr_title"))
    if len(rat.split()) > 45: warns.append("rationale > 45 words")
    if len(rem.split()) > 60: warns.append("remediation > 60 words")
    if len(title) > 72: warns.append("pr_title > 72 chars")
    if not re.match(r"^(fix|chore|build)\([a-z-]+\): ", title):
        warns.append("pr_title not Conventional Commits")
    if re.search(r"\blatest\b", rem, re.I) and "latest tag" not in rem.lower() and ":latest" not in rem:
        errs.append("remediation says 'latest'")

    cve, fixed = inp.get("cve_id"), inp.get("fixed_in")
    if cve:
        if cve not in ANCHORS:
            if strict_anchors:
                errs.append(f"CVE not in anchor list: {cve}")
        else:
            cvss, anchor_fix = ANCHORS[cve]
            if inp.get("cvss_score") is not None and abs(float(inp["cvss_score"]) - cvss) > 0.05:
                errs.append(f"{cve} cvss {inp['cvss_score']} != {cvss}")
            if fixed and fixed != anchor_fix and not fixed.startswith(anchor_fix.split(".")[0]):
                warns.append(f"{cve} fixed_in {fixed} differs from anchor {anchor_fix}")
        if not fixed:
            errs.append("CVE finding without fixed_in")
    allowed = {v for v in (fixed, inp.get("current_version")) if v}
    for v in VERSION_RE.findall(rem):
        v = v.rstrip(".,;)")
        if allowed and not any(v == a or a.startswith(v) or v.startswith(a) for a in allowed):
            # ignore non-package numbers like UID 10001 or 90 days (no dots) - regex already needs a dot
            errs.append(f"remediation version {v} not from input")
            break

    blob = json.dumps(inp) + json.dumps(out)
    for pat in SECRET_PATTERNS:
        for m in pat.findall(blob):
            if m not in ALLOWED_FAKE:
                errs.append("unmasked secret-looking string")
                break
    return errs, warns


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--split", type=int, default=0, help="rows to hold out as test set")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    rows = load_rows(a.path)
    clean, bad, warn_count = [], Counter(), Counter()
    seen_inputs = set()
    for idx, r in enumerate(rows):
        try:
            inp = as_obj(r["input"])
        except Exception:
            bad["input not JSON"] += 1
            continue
        out, perr = parse_output_strict(r["output"])
        if perr:
            bad[f"output {perr}"] += 1
            continue
        errs, warns = check_row(inp, out)
        key = json.dumps(inp, sort_keys=True)
        if key in seen_inputs:
            errs.append("duplicate input")
        seen_inputs.add(key)
        for w in warns: warn_count[w.split(" (")[0]] += 1
        if errs:
            for e in errs: bad[re.sub(r"CVE-\d+-\d+|[\d.]+[\w.+~-]*", "#", e)] += 1
            continue
        clean.append({"input": inp, "output": out})

    n = len(rows)
    print(f"\nRows loaded: {n}   clean: {len(clean)} ({len(clean)/max(n,1):.1%})   rejected: {n-len(clean)}")
    if bad:
        print("\nRejection reasons:")
        for k, v in bad.most_common(): print(f"  {v:5d}  {k}")
    if warn_count:
        print("\nWarnings (rows kept):")
        for k, v in warn_count.most_common(): print(f"  {v:5d}  {k}")

    ft = Counter(r["input"].get("finding_type") for r in clean)
    pr = Counter(r["output"]["priority"] for r in clean)
    print("\nFinding types:", dict(ft))
    print("Priorities:   ", {p: pr.get(p, 0) for p in PRIORITIES})

    cross = defaultdict(Counter)
    for r in clean: cross[r["input"].get("finding_type")][r["output"]["priority"]] += 1
    print("\nPriority by finding type:")
    print(f"  {'':18}" + "".join(f"{p[:8]:>10}" for p in PRIORITIES))
    for t, c in sorted(cross.items(), key=lambda x: str(x[0])):
        print(f"  {str(t):18}" + "".join(f"{c.get(p,0):>10}" for p in PRIORITIES))
        missing = [p for p in PRIORITIES if not c.get(p)]
        if missing: print(f"  {'':18}  missing: {missing}")

    contrast = sum(1 for r in clean if (r["input"].get("cvss_score") or 0) >= 7.0
                   and r["output"]["priority"] in ("Low", "False-Positive"))
    print(f"\nContrast rows (CVSS >= 7.0 but Low/FP): {contrast}  (target >= 225)")

    per_cve = defaultdict(Counter)
    for r in clean:
        if r["input"].get("cve_id"): per_cve[r["input"]["cve_id"]][r["output"]["priority"]] += 1
    print("\nPer-CVE rows (flag: <4 rows, >40 rows, or only one priority):")
    for cve in ANCHORS:
        c = per_cve.get(cve, Counter()); tot = sum(c.values())
        flag = "  <--" if tot < 4 or tot > 40 or len(c) < 2 else ""
        print(f"  {cve:16} {tot:4d}  {dict(c)}{flag}")

    def is_unknown(ctx):
        ctx = ctx if isinstance(ctx, dict) else {}
        return (ctx.get("scope") == "unknown" or ctx.get("exposure") == "unknown"
                or str(ctx.get("reachability", "")).lower().startswith("unknown"))
    unknown = sum(1 for r in clean if is_unknown(r["input"].get("context")))
    print(f"\nUnknown-context rows: {unknown} ({unknown/max(len(clean),1):.1%}, target ~5%)")

    if a.split:
        rng = random.Random(a.seed)
        by_p = defaultdict(list)
        for r in clean: by_p[r["output"]["priority"]].append(r)
        test, train = [], []
        for p, items in by_p.items():
            rng.shuffle(items)
            k = round(a.split * len(items) / len(clean))
            test += items[:k]; train += items[k:]
        rng.shuffle(train); rng.shuffle(test)
        for name, data in (("train.jsonl", train), ("test.jsonl", test)):
            with open(name, "w") as f:
                for r in data:
                    f.write(json.dumps({"input": json.dumps(r["input"]),
                                        "output": json.dumps(r["output"])}) + "\n")
        print(f"\nWrote train.jsonl ({len(train)}) and test.jsonl ({len(test)}), stratified by priority.")


if __name__ == "__main__":
    main()
