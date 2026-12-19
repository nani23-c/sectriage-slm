---
language:
- en
license: apache-2.0
base_model: BASE_MODEL_ID
tags:
- security
- appsec
- vulnerability-triage
- devsecops
- structured-output
- adaption
- adaptive-intelligence-challenge
pipeline_tag: text-generation
---

# SecTriage-SLM

**SecTriage-SLM** is a small open-weights model that triages application-security scanner findings. It reads one raw finding (a Maven or npm/PyPI dependency CVE, a container image CVE, a leaked secret, or a misconfiguration) together with its deployment context, and returns a strict JSON verdict: priority, whether it is exploitable, why, the exact fix, and a ready-to-use PR title.

Built end-to-end on [Adaption](https://adaptionlabs.ai/) for the **Adaptive Intelligence Challenge (Dec 2026)**.

## Why this matters

Scanners such as Snyk, Black Duck, Qualys and RHACS rank findings by CVSS score, which knows nothing about how the code is deployed. A CVSS 10.0 alert on a test-scoped library, or on `log4j-api` when `log4j-core` isn't on the classpath, still lands on an engineer's desk. SecTriage-SLM is trained to decide priority from **context**: scope, exposure, reachability, distro backports and exploit preconditions.

## How it was built

| Step | Adaption feature | What was done |
| :--- | :--- | :--- |
| Data | Invent a Dataset | 1,200 synthetic triage examples generated, cleaned to 1,031: 378 dependency (Maven, npm, PyPI), 207 container image, 243 secret, 203 misconfiguration. Split 831 train / 200 held-out test. |
| Analysis | Visualize Data | Checked label balance per finding type and the high-CVSS / low-priority "contrast" rows. |
| Training | AutoScientist | Fine-tuned `BASE_MODEL_ID` for valid JSON, priority accuracy and grounded remediation. |

**Design choices that make the data trustworthy**

- **Context decides, not the CVE.** The data covers 278 CVEs, with Log4Shell, Spring4Shell, lodash and others appearing under several different priorities depending on context, and no CVE in more than 40 rows. 289 rows have CVSS ≥ 7.0 but are labelled Low or False-Positive.
- **Grounded fix versions.** The model is trained to copy the fix version from the scanner's `fixed_in` field rather than recall it, so it doesn't invent versions. CVE details in the synthetic inputs (package, score, fixed version) were not individually verified and should not be used as an advisory source.
- **Rules applied in a fixed order** (False-Positive → Low → Critical → High → Medium), so the same facts always get the same label, and `is_exploitable` always follows from `priority`.
- **Remediation is grounded.** Version bumps use only the `fixed_in` value from the input.
- **Cleaned with [`clean_dataset.py`](https://github.com/nani23-c/sectriage-slm).** It stripped persona text the generator wrapped around 364 inputs, removed extra output keys, and dropped rows with invalid JSON, invented remediation versions, unverifiable 2025+ CVE IDs, missing fix versions or duplicates. 200 rows were held out for evaluation, stratified by priority.

## Evaluation (200 held-out rows)

Both models received the same system prompt and the same inputs, decoded greedily. Scored with [`evaluate.py`](https://github.com/nani23-c/sectriage-slm).

| Metric | Base (`BASE_MODEL_ID`) | SecTriage-SLM |
| :--- | :---: | :---: |
| Valid JSON output rate | X% | Y% |
| Priority accuracy | X% | Y% |
| Priority macro-F1 | X | Y |
| Exploitability F1 | X | Y |
| Remediation uses correct fix version | X% | Y% |
| Remediation with an invented version (lower is better) | X% | Y% |

## Output schema

```json
{"priority": "Critical|High|Medium|Low|False-Positive",
 "is_exploitable": true,
 "rationale": "1-2 sentences naming the deciding context fact",
 "remediation": "one concrete action using the input's fixed_in version",
 "pr_title": "Conventional Commits title, max 72 chars"}
```

## Example

**Input**

```json
{
  "scanner": "Black Duck",
  "finding_type": "dependency",
  "ecosystem": "maven",
  "artifact": "pom.xml",
  "package_name": "org.apache.logging.log4j:log4j-api",
  "current_version": "2.14.1",
  "fixed_in": "2.17.1",
  "cve_id": "CVE-2021-44228",
  "rule_id": null,
  "cvss_score": 10.0,
  "dependency_path": "billing-svc > spring-boot-starter-logging@2.5.6 > log4j-to-slf4j@2.14.1 > log4j-api@2.14.1",
  "location": null,
  "description": "Log4j2 JNDI features allow remote code execution via crafted log messages.",
  "context": {
    "scope": "runtime",
    "exposure": "internet-facing",
    "reachability": "log4j-core is not on the classpath (mvn dependency:tree); logging goes to Logback via log4j-to-slf4j.",
    "notes": null
  }
}
```

**Output**

```json
{
  "priority": "False-Positive",
  "is_exploitable": false,
  "rationale": "Log4Shell lives in log4j-core's JNDI lookup, and log4j-core is absent; log4j-api here only bridges calls to Logback.",
  "remediation": "Add a Black Duck ignore for CVE-2021-44228 on log4j-api with justification 'log4j-core absent per mvn dependency:tree', review in 90 days.",
  "pr_title": "chore(scanner): suppress CVE-2021-44228 false positive on log4j-api"
}
```

## Usage

```python
import json
from transformers import AutoModelForCausalLM, AutoTokenizer

model_id = "TejDeep23/SecTriage-SLM"
tok = AutoTokenizer.from_pretrained(model_id)
model = AutoModelForCausalLM.from_pretrained(model_id, device_map="auto")

system = ("You are an application-security triage assistant. Given one scanner finding as JSON, "
          "reply with JSON only, no markdown, with exactly these keys in order: priority, "
          "is_exploitable, rationale, remediation, pr_title.")
finding = {...}  # one scanner finding in the input schema above

msgs = [{"role": "system", "content": system},
        {"role": "user", "content": json.dumps(finding)}]
ids = tok.apply_chat_template(msgs, add_generation_prompt=True, return_tensors="pt").to(model.device)
out = model.generate(ids, max_new_tokens=320, do_sample=False)
print(json.loads(tok.decode(out[0, ids.shape[1]:], skip_special_tokens=True)))
```

## Limitations

- Trained on synthetic, unverified scanner findings. It relies on the context and `fixed_in` you supply, not on knowledge of the CVE itself, and it knows nothing of advisories published after its training data.
- Some labels in the synthetic data are noisy. In particular, the line between Low (real but unreachable) and False-Positive (scanner is wrong) isn't always followed, and Medium is under-represented (91 of 1,031 rows).
- Its verdict is only as good as the `context` block. If scope or reachability is missing, it assumes the code is shipped and reachable, which is deliberate but conservative.
- It's an aid for triage queues, not a replacement for a security review. Confirm Critical and False-Positive verdicts before acting on them.

## Links

- Code and evaluation scripts: https://github.com/nani23-c/sectriage-slm
- Kaggle: KAGGLE_URL
- Challenge: Adaptive Intelligence Challenge by Adaption & HackCulture
