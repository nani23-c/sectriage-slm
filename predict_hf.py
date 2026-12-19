"""Run a Hugging Face model over test.jsonl and save predictions (use on a Kaggle GPU).

Usage:
  python predict_hf.py Qwen/Qwen2.5-3B-Instruct test.jsonl preds_base.jsonl
  python predict_hf.py your-hf-user/SecTriage-SLM test.jsonl preds_tuned.jsonl
"""
import json, sys
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from common import SYSTEM_PROMPT, load_rows

model_id, test_path, out_path = sys.argv[1:4]
tok = AutoTokenizer.from_pretrained(model_id)
tok.padding_side = "left"
if tok.pad_token is None:
    tok.pad_token = tok.eos_token
model = AutoModelForCausalLM.from_pretrained(model_id, torch_dtype=torch.bfloat16, device_map="auto")
rows = load_rows(test_path)

def prompt(r):
    inp = r["input"] if isinstance(r["input"], str) else json.dumps(r["input"])
    msgs = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": inp}]
    return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

with open(out_path, "w") as f:
    for i in range(0, len(rows), 8):
        batch = [prompt(r) for r in rows[i:i + 8]]
        enc = tok(batch, return_tensors="pt", padding=True).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=320, do_sample=False, pad_token_id=tok.pad_token_id)
        for g in gen[:, enc["input_ids"].shape[1]:]:
            f.write(json.dumps({"raw": tok.decode(g, skip_special_tokens=True).strip()}) + "\n")
        print(f"{min(i + 8, len(rows))}/{len(rows)}", flush=True)
