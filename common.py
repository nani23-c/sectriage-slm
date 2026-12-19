"""Shared helpers for SecTriage-SLM: loading Adaption exports and the CVE anchor table."""
import csv, json, re, sys
from pathlib import Path

PRIORITIES = ["Critical", "High", "Medium", "Low", "False-Positive"]
OUTPUT_KEYS = ["priority", "is_exploitable", "rationale", "remediation", "pr_title"]
EXPLOITABLE = {"Critical": True, "High": True, "Medium": True, "Low": False, "False-Positive": False}

# CVE -> (CVSS, fixed_in), copied from the generation prompt
ANCHORS = {
    "CVE-2021-44228": (10.0, "2.17.1"), "CVE-2022-22965": (9.8, "5.3.18"),
    "CVE-2022-42003": (7.5, "2.13.4.2"), "CVE-2022-42889": (9.8, "1.10.0"),
    "CVE-2015-7501": (9.8, "3.2.2"), "CVE-2022-1471": (9.8, "2.0"),
    "CVE-2023-44487": (7.5, "4.1.100.Final"), "CVE-2022-3602": (7.5, "3.0.7"),
    "CVE-2023-38545": (9.8, "8.4.0"), "CVE-2023-4911": (7.8, "2.36-9+deb12u3"),
    "CVE-2024-3094": (10.0, "5.6.2"), "CVE-2024-6387": (8.1, "9.8p1"),
    "CVE-2022-37434": (9.8, "1.2.13"), "CVE-2020-14343": (9.8, "5.4"),
    "CVE-2023-32681": (6.1, "2.31.0"), "CVE-2023-43804": (8.1, "1.26.17"),
    "CVE-2023-50447": (8.1, "10.2.0"), "CVE-2021-23337": (7.2, "4.17.21"),
    "CVE-2021-44906": (9.8, "1.2.6"), "CVE-2022-25883": (7.5, "7.5.2"),
    "CVE-2024-37890": (7.5, "8.17.1"), "CVE-2023-45857": (6.5, "1.6.0"),
}

SYSTEM_PROMPT = (
    "You are an application-security triage assistant. Given one scanner finding as JSON, "
    "reply with JSON only, no markdown, with exactly these keys in order: "
    '"priority" (Critical|High|Medium|Low|False-Positive), "is_exploitable" (boolean), '
    '"rationale" (1-2 sentences citing the deciding context fact), '
    '"remediation" (one concrete action; use only the input fixed_in version), '
    '"pr_title" (Conventional Commits, max 72 chars).'
)

IN_COLS = ("input", "prompt", "enhanced_prompt", "instruction", "question")
OUT_COLS = ("output", "completion", "enhanced_completion", "response", "answer")


def load_rows(path):
    """Load .jsonl, .json or .csv; return list of dicts with raw 'input' and 'output'."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix == ".csv":
        recs = list(csv.DictReader(text.splitlines()))
    elif p.suffix == ".json":
        data = json.loads(text)
        recs = data if isinstance(data, list) else data.get("data") or data.get("rows")
    else:
        recs = [json.loads(l) for l in text.splitlines() if l.strip()]
    rows = []
    for r in recs:
        lower = {k.lower(): v for k, v in r.items()}
        i = next((lower[c] for c in IN_COLS if c in lower), None)
        o = next((lower[c] for c in OUT_COLS if c in lower), None)
        if i is None or o is None:
            sys.exit(f"Can't find input/output columns. Columns seen: {list(r)}")
        rows.append({"input": i, "output": o})
    return rows


def as_obj(v):
    """Parse a field that may already be a dict or may be a JSON string."""
    if isinstance(v, dict):
        return v
    return json.loads(v)


def parse_output_strict(raw):
    """Strict parse: plain JSON object, no fences or extra text. Returns (obj, error)."""
    if isinstance(raw, dict):
        return raw, None
    s = raw.strip()
    if s.startswith("```"):
        return None, "markdown fence"
    try:
        obj = json.loads(s)
    except json.JSONDecodeError as e:
        return None, f"invalid JSON ({e.msg})"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    return obj, None


VERSION_RE = re.compile(r"\b\d+(?:\.\d+)+(?:[.\-+~][0-9A-Za-z.+~\-]*)?")


def parse_output_lenient(raw):
    """Strict parse first; otherwise extract the first JSON object in the text
    (handles stray tokens such as thinking markers around the answer)."""
    obj, err = parse_output_strict(raw)
    if err is None:
        return obj, None
    if isinstance(raw, dict):
        return raw, None
    dec = json.JSONDecoder()
    i = raw.find("{")
    while i != -1:
        try:
            cand, _ = dec.raw_decode(raw[i:])
            if isinstance(cand, dict) and "priority" in cand:
                return cand, None
        except json.JSONDecodeError:
            pass
        i = raw.find("{", i + 1)
    return None, "no JSON object found"
