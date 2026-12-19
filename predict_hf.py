"""Run a model over a test file and save predictions (Colab or Kaggle GPU).

Works with a full model or a LoRA adapter repo/folder (needs `pip install peft`).

Usage:
  python predict_hf.py Qwen/Qwen3-4B-Base test_eval.jsonl preds_base.jsonl
  python predict_hf.py TejDeep23/SecTriage-SLM test_eval.jsonl preds_tuned.jsonl --base Qwen/Qwen3-4B-Base
  python predict_hf.py ./adapter_folder test_eval.jsonl preds_tuned.jsonl --base Qwen/Qwen3-4B-Base

Options:
  --base MODEL    base model for a LoRA adapter (overrides adapter_config.json)
  --no-system     send only the finding, without the system prompt
"""
import argparse, json, os
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from common import SYSTEM_PROMPT, load_rows


def adapter_config(model_id):
    """Return the adapter_config.json dict if model_id is a LoRA adapter, else None."""
    if os.path.isdir(model_id):
        p = os.path.join(model_id, "adapter_config.json")
        return json.load(open(p)) if os.path.exists(p) else None
    try:
        from huggingface_hub import hf_hub_download
        return json.load(open(hf_hub_download(model_id, "adapter_config.json")))
    except Exception:
        return None


def load_tokenizer(*candidates):
    for c in candidates:
        if not c:
            continue
        try:
            return AutoTokenizer.from_pretrained(c)
        except Exception:
            pass
    raise SystemExit(f"Could not load a tokenizer from {candidates}")


ap = argparse.ArgumentParser()
ap.add_argument("model_id")
ap.add_argument("test_path")
ap.add_argument("out_path")
ap.add_argument("--base", default=None)
ap.add_argument("--no-system", action="store_true")
ap.add_argument("--batch", type=int, default=8)
a = ap.parse_args()

# T4 GPUs (free Colab/Kaggle) have no native bfloat16, so fall back to float16 there
dtype = torch.bfloat16 if torch.cuda.is_available() and torch.cuda.is_bf16_supported() else torch.float16

cfg = adapter_config(a.model_id)
if cfg:
    from peft import PeftModel
    base_id = a.base or cfg.get("base_model_name_or_path")
    print(f"LoRA adapter detected; base model: {base_id}")
    model = AutoModelForCausalLM.from_pretrained(base_id, dtype=dtype, device_map="auto")
    model = PeftModel.from_pretrained(model, a.model_id)
    model = model.merge_and_unload()
    tok = load_tokenizer(a.model_id, base_id)
else:
    model = AutoModelForCausalLM.from_pretrained(a.model_id, dtype=dtype, device_map="auto")
    tok = load_tokenizer(a.model_id)
model.eval()

tok.padding_side = "left"
if tok.pad_token is None:
    tok.pad_token = tok.eos_token
rows = load_rows(a.test_path)


def prompt(r):
    inp = r["input"] if isinstance(r["input"], str) else json.dumps(r["input"])
    msgs = [] if a.no_system else [{"role": "system", "content": SYSTEM_PROMPT}]
    msgs.append({"role": "user", "content": inp})
    return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)


with open(a.out_path, "w") as f:
    for i in range(0, len(rows), a.batch):
        batch = [prompt(r) for r in rows[i:i + a.batch]]
        enc = tok(batch, return_tensors="pt", padding=True).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=320, do_sample=False, pad_token_id=tok.pad_token_id)
        for g in gen[:, enc["input_ids"].shape[1]:]:
            f.write(json.dumps({"raw": tok.decode(g, skip_special_tokens=True).strip()}) + "\n")
        print(f"{min(i + a.batch, len(rows))}/{len(rows)}", flush=True)
