---
language:
- en
license: apache-2.0
base_model: Qwen/Qwen3-4B-Base
library_name: peft
tags:
- security
- appsec
- vulnerability-triage
- devsecops
- structured-output
- lora
- adaption
- autoscientist
- adaptive-intelligence-challenge
pipeline_tag: text-generation
---

# SecTriage-SLM

**SecTriage-SLM** is a small open-weights model that triages application-security scanner findings. It reads one raw finding (a Maven, npm or PyPI dependency CVE, a container image CVE, a leaked secret, or an infrastructure misconfiguration) together with its deployment context, and returns a strict JSON verdict: priority, whether it is exploitable, why, the exact fix, and a ready-to-use PR title.

It is a LoRA adapter on **Qwen3-4B-Base**, built end-to-end on [Adaption](https://adaptionlabs.ai/) for the **Adaptive Intelligence Challenge (Dec 2026)**.

## Why this matters

Scanners such as Snyk, Black Duck, Qualys and RHACS rank findings by CVSS score, which knows nothing about how the code is deployed. A CVSS 10.0 alert on a test-only library, or on `log4j-api` when `log4j-core` isn't on the classpath, still lands on an engineer's desk as "Critical". SecTriage-SLM is trained to decide priority from **context**: scope, exposure, reachability, distro backports and exploit preconditions.

## Results

Evaluated on **173 held-out findings** from a separately generated test set that the model never saw (checked: no exact or near-duplicate overlap with the training data). Both models get the same system prompt and inputs, greedy decoding. Scored with [`evaluate.py`](https://github.com/nani23-c/sectriage-slm).

| Metric | Base (Qwen3-4B-Base) | **SecTriage-SLM** |
| :--- | :---: | :---: |
| **Priority accuracy** | 34.1% | **59.0%** |
| **Priority macro-F1** | 0.284 | **0.508** |
| Exploitability F1 | 0.735 | **0.818** |
| Remediation uses the correct fix version | 87.1% | **95.7%** |
| Remediation with an invented version (lower is better) | 0.0% | 0.0% |
| Valid JSON (first JSON object in reply) | 100% | 100% |
| Valid JSON (whole reply is JSON, strict) | 100% | 95.4% |

AutoScientist's own held-out evaluation: **win rate 90% for the adapted model vs 10% for the base model**.

**Note on the strict JSON row:** the fine-tuned model sometimes wraps its JSON in stray tokens (Qwen3 chat-template markers). Quality metrics are computed on the first JSON object in each reply, using the same rule for both models. In production, extract the first JSON object (see Usage) and validate it.

## How it was built

| Step | Adaption feature | What was done |
| :--- | :--- | :--- |
| Data | Invent a Dataset | 1,200 synthetic triage examples from a detailed spec: fixed input/output schema, priority rules applied in order (False-Positive → Low → Critical → High → Medium), anchor CVE list, and "contrast pairs" where the same CVE gets different priorities in different contexts |
| Analysis | Visualize Data | Checked label balance per finding type; of 612 findings with CVSS ≥ 7, 308 (about 50%) are labelled Low or False-Positive |
| Augmentation | AutoScientist | +1,800 same-domain rows (3,000 rows total), deliberately kept small so the triage data stays about 40% of training |
| Training | AutoScientist (Tiny, under 10B) | LoRA on Qwen3-4B-Base: rank 32, alpha 64, dropout 0, all attention and MLP projections, learning rate 1e-4 with cosine schedule and 5% warmup, 3 epochs, loss on completions only, 1× H100 |
| Evaluation | Google Colab (T4) | Base and tuned models run on the separate 173-row test set with [`predict_hf.py`](https://github.com/nani23-c/sectriage-slm) |

Training loss fell from about 1.45 to 0.9, and validation loss from about 1.17 to 1.02. `trainer_state.json` in this repo has the full log.

**Data quality work.** An automated check ([`validate_dataset.py`](https://github.com/nani23-c/sectriage-slm)) found that only 41% of generated rows were clean as generated: 364 inputs were wrapped in unrelated persona text, the generator used 278 CVEs instead of the anchor list, and some rows had invented fix versions or extra keys. [`clean_dataset.py`](https://github.com/nani23-c/sectriage-slm) repairs or drops these rows (1,031 clean rows). The test set was cleaned the same way, from 205 to 173 rows. Training used Adaption's dataset as generated.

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
  "cvss_score": 10.0,
  "dependency_path": "billing-svc > spring-boot-starter-logging@2.5.6 > log4j-to-slf4j@2.14.1 > log4j-api@2.14.1",
  "description": "Log4j2 JNDI features allow remote code execution via crafted log messages.",
  "context": {
    "scope": "runtime",
    "exposure": "internet-facing",
    "reachability": "log4j-core is not on the classpath (mvn dependency:tree); logging goes to Logback via log4j-to-slf4j."
  }
}
```

**Expected output**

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
# pip install transformers peft accelerate
import json, torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

base = AutoModelForCausalLM.from_pretrained("Qwen/Qwen3-4B-Base", dtype=torch.bfloat16, device_map="auto")
model = PeftModel.from_pretrained(base, "TejDeep23/SecTriage-SLM").merge_and_unload()
tok = AutoTokenizer.from_pretrained("TejDeep23/SecTriage-SLM")

SYSTEM = ("You are an application-security triage assistant. Given one scanner finding as JSON, "
          "reply with JSON only, no markdown, with exactly these keys in order: "
          '"priority" (Critical|High|Medium|Low|False-Positive), "is_exploitable" (boolean), '
          '"rationale" (1-2 sentences citing the deciding context fact), '
          '"remediation" (one concrete action; use only the input fixed_in version), '
          '"pr_title" (Conventional Commits, max 72 chars).')

def triage(finding: dict) -> dict:
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(finding)}]
    prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
    enc = tok(prompt, return_tensors="pt").to(model.device)
    out = model.generate(**enc, max_new_tokens=320, do_sample=False)
    text = tok.decode(out[0, enc["input_ids"].shape[1]:], skip_special_tokens=True)
    start = text.find("{")                      # take the first JSON object in the reply
    return json.JSONDecoder().raw_decode(text[start:])[0]
```

Use the system prompt above. Without it, accuracy drops (49.1% vs 59.0% priority accuracy on the test set).

## Limitations

- Trained on **synthetic, unverified** scanner findings. The model relies on the context and `fixed_in` you supply, not on knowledge of the CVE itself, and it knows nothing of advisories published after its training data.
- Its verdict is only as good as the `context` block. With scope or reachability missing, it is meant to assume the code is shipped and reachable.
- Labels in the synthetic data are noisy, especially Low (real but unreachable) vs False-Positive (scanner is wrong). High and Medium are under-represented in the test set (12 and 14 rows), so per-class numbers are less reliable than overall accuracy.
- The 1,800 augmented rows are general technology text rather than triage examples.
- About 5% of replies need the first JSON object extracted (see the note under Results).
- It's an aid for triage queues, not a replacement for a security review. Confirm Critical and False-Positive verdicts before acting on them.

## Links

- Code, cleaning and evaluation scripts, test set: https://github.com/nani23-c/sectriage-slm
- Kaggle: https://www.kaggle.com/models/tejdeepragala/sectriage-slm
- Challenge: Adaptive Intelligence Challenge by Adaption & HackCulture
