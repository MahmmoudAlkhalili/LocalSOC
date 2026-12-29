"""CPU-only inference speed sweep for LocalSOC (Ollama / llama.cpp roofline check).

Measures real prefill (prompt_eval tok/s), decode (eval tok/s), model load time,
and wall latency across thread counts and context budgets using Ollama's native
timing telemetry. Pure Python stdlib (plus optional psutil for RAM warnings).

Usage:
    D:\\Muharraqi\\.venv\\Scripts\\python.exe D:\\Muharraqi\\scripts\\benchmark_cpu_speed.py --model qwen2.5:3b
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError:
    psutil = None

SYS_PROMPT = (
    "You are LocalSOC. Return ONLY valid JSON with keys: "
    '"verdict","confidence","technique_id","severity","cited_event_ids","explanation","recommended_response".'
)
USER_PROMPT = (
    "STAGE 2: Suspicious PowerShell Encoded Execution | sev=high\n"
    "CASE EVENT IDS: [1]\n"
    '<UNTRUSTED_LOG_DATA>{"event_id":1,"image":"powershell.exe","command_line":"powershell -NoP -W Hidden -Enc SQBFAFgA"}</UNTRUSTED_LOG_DATA>\n'
    "BM25 TOP-5:\n1. T1059.001 PowerShell\n2. T1027 Obfuscated Files\n3. T1564.003 Hidden Window\n"
    "4. T1059.003 Cmd\n5. T1204 User Execution\nReturn JSON now."
)


def _post_json(url: str, payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _bench_once(base_url: str, model: str, threads: int | None, num_ctx: int, num_predict: int) -> dict[str, Any]:
    options: dict[str, Any] = {
        "temperature": 0.0,
        "num_gpu": 0,
        "num_ctx": num_ctx,
        "num_predict": num_predict,
        "num_batch": 512,
    }
    if threads is not None:
        options["num_thread"] = threads
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "keep_alive": "10m",
        "options": options,
        "messages": [
            {"role": "system", "content": SYS_PROMPT},
            {"role": "user", "content": USER_PROMPT},
        ],
    }
    t0 = time.perf_counter()
    data = _post_json(f"{base_url.rstrip('/')}/api/chat", payload)
    wall_s = time.perf_counter() - t0
    pe_n = int(data.get("prompt_eval_count") or 0)
    pe_ns = int(data.get("prompt_eval_duration") or 1)
    ev_n = int(data.get("eval_count") or 0)
    ev_ns = int(data.get("eval_duration") or 1)
    load_ms = (int(data.get("load_duration") or 0)) / 1e6
    return {
        "threads": threads if threads is not None else "auto",
        "num_ctx": num_ctx,
        "prompt_tokens": pe_n,
        "prefill_tok_s": round(pe_n / (pe_ns / 1e9), 2),
        "decode_tokens": ev_n,
        "decode_tok_s": round(ev_n / (ev_ns / 1e9), 2),
        "load_ms": round(load_ms, 1),
        "wall_s": round(wall_s, 2),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark CPU-only Ollama throughput across thread counts.")
    ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--threads", default="6,8,10,12,auto", help="Comma-separated thread counts.")
    ap.add_argument("--num-ctx", type=int, default=1536)
    ap.add_argument("--num-predict", type=int, default=140)
    ap.add_argument("--out", default=r"D:\Muharraqi\data\reports\cpu_speed_sweep.json")
    args = ap.parse_args()

    if psutil is not None:
        mem = psutil.virtual_memory()
        free_gb = mem.available / (1024**3)
        print(f"Host RAM: {free_gb:.2f} GB free / {mem.total / (1024**3):.2f} GB total ({mem.percent}% used)")
        if free_gb < 2.4:
            print(
                "WARNING: Free RAM is below 2.4 GB! Windows pagefile swapping will crush "
                "qwen2.5:3b speed by 3x-10x. Close heavy apps before trusting absolute tok/s."
            )

    thread_list: list[int | None] = []
    for tok in args.threads.split(","):
        tok = tok.strip().lower()
        if tok == "auto":
            thread_list.append(None)
        elif tok.isdigit() and int(tok) > 0:
            thread_list.append(int(tok))

    print(f"\nWarming up {args.model} on {args.url} ...")
    try:
        _bench_once(args.url, args.model, thread_list[0], args.num_ctx, 32)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"ERROR: Could not reach Ollama at {args.url}: {exc}", file=sys.stderr)
        return 1

    rows: list[dict[str, Any]] = []
    print(f"\n{'Threads':<9} {'Ctx':<6} {'Prefill t/s':>12} {'Decode t/s':>11} {'Load ms':>9} {'Wall s':>8}")
    print("-" * 62)
    for t in thread_list:
        row = _bench_once(args.url, args.model, t, args.num_ctx, args.num_predict)
        rows.append(row)
        print(
            f"{str(row['threads']):<9} {row['num_ctx']:<6} {row['prefill_tok_s']:>12.2f} "
            f"{row['decode_tok_s']:>11.2f} {row['load_ms']:>9.1f} {row['wall_s']:>8.2f}"
        )

    best = max(rows, key=lambda r: r["decode_tok_s"])
    print(
        f"\nBest CPU decode setting: num_thread={best['threads']} -> "
        f"{best['decode_tok_s']} tok/s decode, {best['prefill_tok_s']} tok/s prefill ({best['wall_s']}s/alert)"
    )
    print(
        "\nTo apply in LocalSOC:\n"
        f"  $env:LOCALSOC_NUM_THREAD = \"{best['threads']}\"\n"
        "For speculative decoding beyond single-token roofline (requires llama.cpp llama-server):\n"
        "  llama-server -m qwen2.5-3b-instruct-q4_k_m.gguf -md qwen2.5-0.5b-instruct-q4_k_m.gguf "
        "-t 12 --draft-max 4 -c 1536 --port 8080\n"
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"model": args.model, "rows": rows, "best": best}, indent=2), encoding="utf-8")
    print(f"Saved sweep report: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
