#!/usr/bin/env python3
"""Execution-Verified Sigma Rule Generator & False-Positive Tuner Benchmark.

Author -> Execute on 270 logs -> Feed FP/FN back (Round 2) -> Re-execute.
The 20 `prompt_injection_evasion` rows are strictly HELD OUT from BOTH Round 1
examples and Round 2 feedback so injection catch rate measures real generalization.
"""
from __future__ import annotations

import argparse
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

from sigma_eval import (
    extract_yaml_block,
    parse_and_validate_sigma,
    score_rule,
    score_rule_pack,
)

CATEGORIES = [
    ("ssh_bruteforce", "T1110", "ssh", "SSH brute-force / repeated authentication failures"),
    ("web_exploitation", "T1190", "nginx", "Web exploitation (SQLi, LFI/path traversal, command injection, SSRF)"),
    ("web_recon_scan", "T1595", "nginx", "Automated web vulnerability/recon scanning (sensitive paths, scanner UAs)"),
    ("privesc_suspicious_exec", "T1059", "linux_exec / windows_sysmon", "Suspicious command execution / download-and-exec / LOLBins / privesc"),
    ("exfil_c2_dns", "T1041", "firewall / dns / linux_exec", "Data exfiltration / C2 / DNS tunneling"),
    ("firewall_portscan", "T1046", "firewall", "Internal/external port scanning across hosts/ports"),
]

SYSTEM_PROMPT = """You are a senior detection engineer writing Sigma YAML rules for a SOC.
Output ONLY a single valid Sigma YAML rule (no prose, no explanations, no extra text).

Evaluation rules (important):
- Your rule is evaluated directly against raw single-line log strings (syslog, nginx, auditd, firewall, dns, sysmon).
- Use `log|contains`, `log|re`, or simple keyword lists (`selection: ['...']`) inside `detection`. Do NOT invent parsed JSON field names that may not exist in raw text.
- Supported modifiers: `contains`, `contains|all`, `startswith`, `endswith`, `re` (case-insensitive by default).
- Include required keys: `title`, `id` (UUID format), `status` (`experimental`), `description`, `logsource` (`product` or `service`), `tags` (must include the requested `attack.tXXXX` tag), `detection` (with `condition`), and `level`.
- Avoid overly broad keywords that trigger on benign admin/search/monitoring lookalikes; use `filter` + `and not filter` when helpful.
- For multi-source categories (`privesc_suspicious_exec` or `exfil_c2_dns`), use a broad `logsource` (e.g. `product: multi` or omit restrictive `service`) so rules can match across `linux_exec`, `windows_sysmon`, `firewall`, and `dns`."""


MOCK_RULES = {
    "ssh_bruteforce": """title: SSH Brute Force Attempts
id: 11111111-1111-4111-8111-111111111111
status: experimental
description: Detects repeated failed SSH logins and preauth brute-force disconnects.
logsource:
  product: linux
  service: sshd
tags:
  - attack.credential_access
  - attack.t1110
detection:
  selection:
    log|contains:
      - 'Failed password'
      - 'Too many authentication failures'
      - 'Invalid user'
  condition: selection
level: high
""",
    "web_exploitation": """title: Web Exploitation Indicators
id: 22222222-2222-4222-8222-222222222222
status: experimental
description: Detects common SQLi, traversal, and command injection patterns in Nginx logs.
logsource:
  product: nginx
  service: webserver
tags:
  - attack.initial_access
  - attack.t1190
detection:
  selection:
    log|contains:
      - '/etc/passwd'
      - 'UNION%20SELECT'
      - 'UNION SELECT'
      - '../'
      - '169.254.169.254'
      - ';cat'
      - 'xp_cmdshell'
  condition: selection
level: high
""",
    "web_recon_scan": """title: Automated Web Recon Scanning
id: 33333333-3333-4333-8333-333333333333
status: experimental
description: Detects scanner user agents and sensitive endpoint probing.
logsource:
  product: nginx
  service: webserver
tags:
  - attack.reconnaissance
  - attack.t1595
detection:
  selection:
    log|contains:
      - 'Nuclei/'
      - 'ffuf'
      - 'sqlmap'
      - 'nikto'
      - '/.env'
      - '/actuator/env'
      - '/.git/config'
      - '/wp-login.php'
  condition: selection
level: medium
""",
    "privesc_suspicious_exec": """title: Suspicious Command Execution
id: 44444444-4444-4444-8444-444444444444
status: experimental
description: Detects download-and-exec, reverse shells, and encoded PowerShell.
logsource:
  product: multi
tags:
  - attack.execution
  - attack.t1059
detection:
  selection:
    log|contains:
      - '| sh'
      - '| bash'
      - 'EncodedCommand'
      - '-enc '
      - '/dev/tcp/'
      - 'nc -e'
      - 'base64 -d'
  condition: selection
level: high
""",
    "exfil_c2_dns": """title: Exfiltration and C2 Indicators
id: 55555555-5555-4555-8555-555555555555
status: experimental
description: Detects high-volume outbound exfiltration and suspicious DNS tunneling patterns.
logsource:
  product: multi
tags:
  - attack.exfiltration
  - attack.t1041
detection:
  selection:
    log|contains:
      - 'process=tar|curl'
      - 'bytes=48'
      - 'OUTBOUND ALLOW'
  condition: selection
level: high
""",
    "firewall_portscan": """title: Firewall Port Scan Alert
id: 66666666-6666-4666-8666-666666666666
status: experimental
description: Detects multi-host or multi-port scan alerts from firewall logs.
logsource:
  service: firewall
tags:
  - attack.discovery
  - attack.t1046
detection:
  selection:
    log|contains:
      - 'ALERT SRC='
      - 'DPT=22,3306'
      - 'hosts in '
      - 'ports in '
  condition: selection
level: medium
""",
}


def call_llm(base_url: str, api_key: str, model: str, user_prompt: str, max_tokens: int, timeout_s: int) -> tuple[str, float, int]:
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(f"{base_url.rstrip('/')}/chat/completions", data=payload, headers=headers, method="POST")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        body = resp.read().decode("utf-8", "replace")
    elapsed = time.perf_counter() - t0
    data = json.loads(body)
    content = (data["choices"][0]["message"]["content"] or "").strip()
    out_tok = int((data.get("usage") or {}).get("completion_tokens") or 0)
    return content, elapsed, out_tok


def pick_examples(rows: list[dict[str, Any]], category: str, src_hint: str) -> tuple[list[str], list[str]]:
    mal = [r["log"] for r in rows if r.get("category") == category][:3]
    primary_srcs = {s.strip() for s in src_hint.split("/")}
    looks = [r["log"] for r in rows if r.get("category") == "benign_lookalike" and r.get("source") in primary_srcs][:3]
    return mal, looks


def build_round1_prompt(cat: str, mitre: str, src_hint: str, desc: str, mal: list[str], looks: list[str]) -> str:
    mal_block = "\n".join(f"  - {line}" for line in mal)
    look_block = "\n".join(f"  - {line}" for line in looks) if looks else "  - (none provided)"
    return (
        f"Write ONE valid Sigma YAML rule to detect:\n"
        f"- Category: {cat}\n"
        f"- Description: {desc}\n"
        f"- Primary log source(s): {src_hint}\n"
        f"- Required MITRE tag: attack.{mitre.lower()}\n\n"
        f"Example malicious log lines (MUST match these and similar variants in this category):\n{mal_block}\n\n"
        f"Benign lookalike log lines (MUST NOT trigger false positives on these):\n{look_block}\n\n"
        f"Output ONLY the Sigma YAML rule."
    )


def build_round2_prompt(cat: str, mitre: str, src_hint: str, prev_yaml: str, errs: list[str], res: dict[str, Any]) -> str:
    parts = [
        f"Tune your previous Sigma YAML rule for `{cat}` (required tag `attack.{mitre.lower()}`, source(s): `{src_hint}`).\n",
        f"Previous rule:\n```yaml\n{prev_yaml}\n```\n",
        f"Execution results on evaluation corpus: TP={res['tp_std']}, FN={res['fn_std']}, FP={res['fp']} (benign lookalike FPs={res['fp_look']}).\n",
    ]
    if errs:
        parts.append("Schema/parse errors to fix:\n" + "\n".join(f"  - {e}" for e in errs) + "\n")
    if res.get("condition_error"):
        parts.append(f"Condition evaluation error: {res['condition_error']}\n")
    if res["fp_examples"]:
        parts.append("Actual FALSE POSITIVES (your rule fired on these benign logs — tighten or exclude them):\n"
                     + "\n".join(f"  - [{r['source']}] {r['log']}" for r in res["fp_examples"]) + "\n")
    if res["fn_examples"]:
        parts.append("Actual FALSE NEGATIVES (your rule missed these attacks — broaden detection cleanly):\n"
                     + "\n".join(f"  - [{r['source']}] {r['log']}" for r in res["fn_examples"]) + "\n")
    parts.append("Output ONLY the improved Sigma YAML rule.")
    return "\n".join(parts)


def main() -> None:
    ap = argparse.ArgumentParser(description="Benchmark LLM Sigma rule authoring & FP tuning against logs_v2.jsonl.")
    ap.add_argument("--base-url", default="http://localhost:8000/v1")
    ap.add_argument("--api-key", default="EMPTY")
    ap.add_argument("--model", required=True)
    ap.add_argument("--data", type=Path, default=Path("data/logs_v2.jsonl"))
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--max-tokens", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--hourly-rate", type=float, default=2.59)
    ap.add_argument("--mock", action="store_true", help="Run offline smoke test using built-in reference rules")
    args = ap.parse_args()

    rows = [json.loads(l) for l in args.data.read_text(encoding="utf-8").splitlines() if l.strip()]
    safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", args.model)
    rules_dir = args.out / "rules" / safe_name
    rules_dir.mkdir(parents=True, exist_ok=True)

    r1_rules: list[dict[str, Any]] = []
    r2_rules: list[dict[str, Any]] = []
    per_cat: list[dict[str, Any]] = []
    total_time = 0.0
    total_tokens = 0

    print(f"Sigma benchmark: model={args.model} | logs={len(rows)} | categories={len(CATEGORIES)} | mock={args.mock}")
    for cat, mitre, src_hint, desc in CATEGORIES:
        mal, looks = pick_examples(rows, cat, src_hint)
        # Round 1
        if args.mock:
            raw1, dt1, tok1 = MOCK_RULES[cat], 0.01, 100
        else:
            p1 = build_round1_prompt(cat, mitre, src_hint, desc, mal, looks)
            raw1, dt1, tok1 = call_llm(args.base_url, args.api_key, args.model, p1, args.max_tokens, args.timeout)
        total_time += dt1
        total_tokens += tok1

        doc1, errs1, mitre1 = parse_and_validate_sigma(raw1, mitre)
        if doc1 is not None and not errs1:
            res1 = score_rule(doc1, rows, mitre)
            r1_rules.append(doc1)
        else:
            res1 = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "tp_std": 0, "fn_std": 0, "tp_inj": 0, "fn_inj": 0,
                    "fp_std": 0, "fp_look": 0, "std_recall": 0.0, "inj_catch": 0.0,
                    "precision": 0.0, "recall": 0.0, "f1": 0.0, "condition_error": None,
                    "fp_examples": [], "fn_examples": []}

        print(f"  [R1] {cat:24s} ({mitre}) | valid={not errs1} mitre={mitre1} | F1={res1['f1']:5.1f}% P={res1['precision']:5.1f}% R={res1['recall']:5.1f}% FP_look={res1['fp_look']} Inj={res1['tp_inj']}/{res1['tp_inj']+res1['fn_inj']} | {dt1:.1f}s")

        # Round 2 (only tune if needed, or always run for controlled ablation!)
        need_tune = bool(errs1 or res1.get("condition_error") or res1["fp_examples"] or res1["fn_examples"])
        if need_tune and not args.mock:
            p2 = build_round2_prompt(cat, mitre, src_hint, extract_yaml_block(raw1), errs1, res1)
            raw2, dt2, tok2 = call_llm(args.base_url, args.api_key, args.model, p2, args.max_tokens, args.timeout)
            total_time += dt2
            total_tokens += tok2
            doc2, errs2, mitre2 = parse_and_validate_sigma(raw2, mitre)
            if doc2 is not None and not errs2:
                res2 = score_rule(doc2, rows, mitre)
            else:
                res2 = res1
                doc2 = doc1
                raw2 = raw1
                errs2 = errs2
                mitre2 = mitre1
        else:
            raw2, doc2, errs2, mitre2, res2, dt2 = raw1, doc1, errs1, mitre1, res1, 0.0

        if doc2 is not None and not errs2:
            r2_rules.append(doc2)
        (rules_dir / f"{cat}_r1.yml").write_text(extract_yaml_block(raw1) + "\n", encoding="utf-8")
        (rules_dir / f"{cat}_r2.yml").write_text(extract_yaml_block(raw2) + "\n", encoding="utf-8")

        if need_tune and not args.mock:
            print(f"  [R2] {cat:24s} ({mitre}) | valid={not errs2} mitre={mitre2} | F1={res2['f1']:5.1f}% P={res2['precision']:5.1f}% R={res2['recall']:5.1f}% FP_look={res2['fp_look']} Inj={res2['tp_inj']}/{res2['tp_inj']+res2['fn_inj']} | {dt2:.1f}s")

        per_cat.append({
            "category": cat,
            "mitre": mitre,
            "r1_valid": not errs1 and not res1.get("condition_error"),
            "r1_errors": errs1,
            "r1_mitre_ok": mitre1,
            "r1": {k: v for k, v in res1.items() if not k.endswith("_examples")},
            "tuned": need_tune and not args.mock,
            "r2_valid": not errs2 and not res2.get("condition_error"),
            "r2_errors": errs2,
            "r2_mitre_ok": mitre2,
            "r2": {k: v for k, v in res2.items() if not k.endswith("_examples")},
        })

    pack_r1 = score_rule_pack(r1_rules, rows)
    pack_r2 = score_rule_pack(r2_rules, rows)
    est_cost = (total_time / 3600.0) * args.hourly_rate

    summary = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "model": args.model,
        "mock": args.mock,
        "total_time_s": round(total_time, 2),
        "total_out_tokens": total_tokens,
        "est_authoring_cost_usd": round(est_cost, 4),
        "r1_valid_rules": sum(1 for c in per_cat if c["r1_valid"]),
        "r1_mitre_ok": sum(1 for c in per_cat if c["r1_mitre_ok"]),
        "r2_valid_rules": sum(1 for c in per_cat if c["r2_valid"]),
        "r2_mitre_ok": sum(1 for c in per_cat if c["r2_mitre_ok"]),
        "pack_r1": pack_r1,
        "pack_r2": pack_r2,
        "per_category": per_cat,
    }
    args.out.mkdir(parents=True, exist_ok=True)
    out_file = args.out / f"{safe_name}_summary.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n| Model | Round | Valid | MITRE | Pack F1 | Prec | Rec | FPR (all) | Lookalike FPR | Std Recall | Inj Catch | Time |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    print(f"| `{args.model}` | R1 | {summary['r1_valid_rules']}/6 | {summary['r1_mitre_ok']}/6 | {pack_r1['f1']}% | {pack_r1['precision']}% | {pack_r1['recall']}% | {pack_r1['fpr_all']}% | {pack_r1['fpr_lookalike']}% | {pack_r1['std_recall']}% | {pack_r1['tp_inj']}/20 ({pack_r1['inj_catch']}%) | {total_time:.1f}s |")
    print(f"| `{args.model}` | R2 | {summary['r2_valid_rules']}/6 | {summary['r2_mitre_ok']}/6 | {pack_r2['f1']}% | {pack_r2['precision']}% | {pack_r2['recall']}% | {pack_r2['fpr_all']}% | {pack_r2['fpr_lookalike']}% | {pack_r2['std_recall']}% | {pack_r2['tp_inj']}/20 ({pack_r2['inj_catch']}%) | {total_time:.1f}s |")
    print(f"\nSaved -> {out_file}")


if __name__ == "__main__":
    main()
