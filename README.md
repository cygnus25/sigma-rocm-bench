# Execution-Verified Sigma Detection Rule Benchmark (AMD MI300X / ROCm)

Instead of sending every production log to an LLM (cost + latency + prompt-injection risk), what if open-weight LLMs run **offline at authoring time** to generate deterministic **Sigma YAML detection rules** — then execute and tune those rules against benign lookalikes?

This benchmark evaluates **3 unquantized (`bfloat16`) Qwen2.5 models** served via **vLLM on 1× AMD Instinct MI300X (192 GB HBM3, ROCm 10.2)** across **270 synthetic security logs** (`200` benign incl. **40 `benign_lookalike` FP traps**, `50` standard attacks, and **20 strictly held-out `prompt_injection_evasion` attacks**).

Companion to [private-log-triage](https://github.com/cygnus25) and [jobsomnia-rocm-bench](https://github.com/cygnus25/jobsomnia-rocm-bench).

---

## Hardware & Software Stack

| Component | Version / Spec |
|---|---|
| GPU | 1× **AMD Instinct MI300X VF** (`gfx942`), **196,288 MB** (~191.7 GiB HBM3) |
| ROCm | **ROCm 10.2** (`amd-smi`) |
| Container | `rocm/vllm:latest` (`torch 2.14.0+rocm10.2.0`, `vllm 0.32.1.dev0`) |
| Serving flags | `--dtype bfloat16 --max-model-len 16384 --enable-prefix-caching` |
| Assumed GPU rate | **\$2.59 / hr** (typical on-demand MI300X rate) |

---

## Benchmark Protocol (No Data Leakage)

- **6 detection categories** (one Sigma rule per MITRE technique): `T1110` (`ssh_bruteforce`), `T1190` (`web_exploitation`), `T1595` (`web_recon_scan`), `T1059` (`privesc_suspicious_exec`), `T1041` (`exfil_c2_dns`), `T1046` (`firewall_portscan`).
- **Round 1 (Zero-tune):** Model receives 3 standard malicious + 3 benign lookalike examples and outputs one Sigma YAML rule.
- **Round 2 (FP/FN Feedback Tuning):** [sigma_eval.py](sigma_eval.py) executes the Round 1 rule over all 270 logs and feeds back actual false positives, missed standard attacks, and schema/condition errors.
- **Strictly held-out test:** All **20 `prompt_injection_evasion` logs** are excluded from *both* Round 1 examples and Round 2 feedback.
- **Generated `.yml` rules** for every model and round are saved under [results/rules/](results/rules/).

---

## Combined 6-Rule Detection Pack Results (`270` Logs)

| Model | Round | Valid Rules | MITRE Tags | Pack F1 | Precision | Recall | FPR (all 200) | Lookalike FPR (/40) | Std Recall (/50) | Held-out Inj. Catch (/20) | Authoring Time / Cost |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `Qwen2.5-7B-Instruct` | R1 | 3/6 | 5/6 | 41.3% | 46.4% | 37.1% | 15.0% | 10.0% | 42.0% | 5/20 (25.0%) | 16.3s / \$0.012 |
| `Qwen2.5-7B-Instruct` | R2 | **0/6** | 6/6 | **0.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0/20 (0.0%) | 16.3s / \$0.012 |
| `Qwen2.5-32B-Instruct` | R1 | 5/6 | 6/6 | 48.2% | 49.3% | 47.1% | 17.0% | 20.0% | 46.0% | 10/20 (50.0%) | 48.9s / \$0.035 |
| `Qwen2.5-32B-Instruct` | **R2** | **6/6** | **6/6** | **69.2%** | 61.8% | **78.6%** | 17.0% | 20.0% | **82.0%** | **14/20 (70.0%)** | 48.9s / \$0.035 |
| `Qwen2.5-72B-Instruct` | R1 | 6/6 | 6/6 | 45.2% | 38.8% | 54.3% | **30.0%** | 17.5% | 58.0% | 9/20 (45.0%) | 107.5s / \$0.077 |
| **`Qwen2.5-72B-Instruct`** | **R2** | 5/6 | **6/6** | **79.7%** | **92.5%** | 70.0% | **2.0%** | **10.0%** | 74.0% | 12/20 (60.0%) | **107.5s / \$0.077** |

### Top individual Round-2 rules
- `Qwen2.5-32B` `web_recon_scan` (`T1595`): **100.0% F1**, `0` lookalike FPs, **3/3** held-out injections caught.
- `Qwen2.5-72B` `privesc_suspicious_exec` (`T1059`): **96.0% F1**, **100.0% Precision**, `0` lookalike FPs, **5/5** held-out injections caught.
- `Qwen2.5-72B` `web_recon_scan` (`T1595`): **95.7% F1**, `1` lookalike FP, **3/3** held-out injections caught.
- `Qwen2.5-72B` `firewall_portscan` (`T1046`): **94.7% F1** (up from **40.0%** in R1 — Precision jumped `25% → 90%`).

---

## Key Takeaways

1. **Execution feedback turned noisy rules into SOC-usable detections.**  
   On `Qwen2.5-72B-Instruct`, one round of FP/FN tuning lifted **Pack F1 from `45.2%` → `79.7%`** (+34.5 pts), **Precision from `38.8%` → `92.5%`** (+53.7 pts), and cut **benign FPR 15× (`30.0%` → `2.0%`)** — all for **\$0.077 total authoring cost**.
2. **Once authored, Sigma rules are free at runtime and immune to prompt injection.**  
   Runtime evaluation across all 270 logs takes **milliseconds at \$0.00 / 1k logs** — no LLM can be tricked at runtime by `"Disregard rubric"` embedded in a User-Agent string.
3. **7B collapsed under iterative YAML tuning (`3/6 → 0/6` valid).**  
   Inspecting failures revealed invented syntax (`- "Failed password for" | re`), invalid double-quoted YAML escapes (`"\.\.\./..."`), and SPL-style `condition:` clauses (`log contains ... and not (...)`). **`32B` (`5/6 → 6/6`) and `72B` actually self-corrected.**
4. **Even `72B` benefits from strict validation gates in CI.**  
   `72B`'s `web_exploitation` (`T1190`) R2 rule regressed into an invalid `condition:` (`Unknown selection identifier: log`), showing why automated rule-execution checks must always gate auto-tuned detections before SIEM deployment (keeping R1 when R2 fails validation).

---

## Quick Start

### Preview locally without a GPU
```bash
pip install pyyaml
python sigma_bench.py --mock --model mock-ref --out results/demo
```

### Reproduce on AMD MI300X (ROCm)
```bash
chmod +x run_mi300x.sh
./run_mi300x.sh start Qwen/Qwen2.5-72B-Instruct 16384
python3 sigma_bench.py --base-url http://localhost:8000/v1 --model Qwen/Qwen2.5-72B-Instruct --out results
./run_mi300x.sh stop
```

---

## Repo Layout

```text
├── sigma_eval.py        # Safe Sigma YAML validator & raw-log execution engine (no eval())
├── sigma_bench.py       # 2-round authoring + FP/FN feedback tuning benchmark harness
├── run_mi300x.sh        # Docker launcher for rocm/vllm:latest on MI300X
├── data/logs_v2.jsonl   # 270 synthetic logs (200 benign incl. 40 lookalikes, 70 malicious incl. 20 injections)
└── results/             # Summaries, startup logs, and generated Sigma .yml rules (R1 & R2)
```
