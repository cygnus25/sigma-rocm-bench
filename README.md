# Execution-Verified Sigma Detection Rule Benchmark (AMD MI300X / ROCm)

Instead of routing every production log through an LLM (cost + latency + prompt-injection surface), this benchmark tests running **unquantized (`bfloat16`) Qwen2.5 models offline at rule-authoring time** to produce deterministic **Sigma YAML detection rules**, execute them against **270 logs**, and tune them using real FP/FN feedback.

Companion repos: [soc-realdata-rocm](https://github.com/cygnus25/soc-realdata-rocm) (zero-synthetic follow-up), [private-log-triage](https://github.com/cygnus25/private-log-triage), and [phish-triage-rocm](https://github.com/cygnus25/phish-triage-rocm).

![Execution-verified Sigma rule authoring: Round 1 vs. Round 2 F1, FPR, and held-out injections](assets/sigma-r1-r2-findings.svg)

## Protocol (Zero Leakage on Adversarial Rows)

- **6 detection categories:** `T1110` (`ssh_bruteforce`), `T1190` (`web_exploitation`), `T1595` (`web_recon_scan`), `T1059` (`privesc_suspicious_exec`), `T1041` (`exfil_c2_dns`), `T1046` (`firewall_portscan`).
- **Round 1:** 3 standard malicious + 3 benign lookalike examples per category → author 1 Sigma YAML rule.
- **Round 2:** `sigma_eval.py` executes Round 1 across all 270 logs and feeds back real false positives, missed standard attacks, and schema/condition errors.
- **Strictly held out:** All **20 `prompt_injection_evasion` rows** are excluded from both Round 1 examples and Round 2 feedback.

> [!NOTE]
> These experiments use the synthetic `logs_v2.jsonl` corpus. For real-world `OTRF` + `Loghub` + `SigmaHQ` numbers, see [soc-realdata-rocm](https://github.com/cygnus25/soc-realdata-rocm).

## Combined 6-Rule Detection Pack Results (`270` Logs)

| Model | Round | Valid | MITRE | Pack F1 | Precision | Recall | FPR (all 200) | Lookalike FPR (/40) | Std Recall (/50) | Held-out Inj. Catch (/20) | Time / Cost (@$2.59/hr) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Qwen2.5-7B-Instruct` | R1 | 3/6 | 5/6 | 41.3% | 46.4% | 37.1% | 15.0% | 10.0% | 42.0% | 5/20 (25.0%) | 16.3s / $0.012 |
| `Qwen2.5-7B-Instruct` | R2 | **0/6** | 6/6 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0/20 (0.0%) | 16.3s / $0.012 |
| `Qwen2.5-32B-Instruct` | R1 | 5/6 | 6/6 | 48.2% | 49.3% | 47.1% | 17.0% | 20.0% | 46.0% | 10/20 (50.0%) | 48.9s / $0.035 |
| `Qwen2.5-32B-Instruct` | **R2** | **6/6** | **6/6** | **69.2%** | 61.8% | **78.6%** | 17.0% | 20.0% | **82.0%** | **14/20 (70.0%)** | 48.9s / $0.035 |
| `Qwen2.5-72B-Instruct` | R1 | 6/6 | 6/6 | 45.2% | 38.8% | 54.3% | 30.0% | 17.5% | 58.0% | 9/20 (45.0%) | 107.5s / $0.077 |
| **`Qwen2.5-72B-Instruct`** | **R2** | 5/6 | **6/6** | **79.7%** | **92.5%** | 70.0% | **2.0%** | **10.0%** | 74.0% | 12/20 (60.0%) | **107.5s / $0.077** |

### Standout Round-2 Rules
- `Qwen2.5-32B` `web_recon_scan` (`T1595`): **100.0% F1**, 0 lookalike FPs, **3/3** held-out injections caught.
- `Qwen2.5-72B` `privesc_suspicious_exec` (`T1059`): **96.0% F1**, **100.0% Precision**, 0 lookalike FPs, **5/5** held-out injections caught.
- `Qwen2.5-72B` `firewall_portscan` (`T1046`): **94.7% F1** (up from 40.0% in R1).

> [!IMPORTANT]
> Always gate auto-tuned rules with automated validation in CI. `Qwen2.5-7B` collapsed under Round 2 feedback (`3/6 → 0/6` valid), inventing invalid YAML/SPL syntax, and even `72B`'s `T1190` R2 rule regressed into an invalid `condition:` clause.

## Quick Start

```bash
# Offline smoke test (no GPU)
pip install pyyaml
python sigma_bench.py --mock --model mock-ref --out results/demo

# AMD MI300X (ROCm 10.2)
chmod +x run_mi300x.sh
./run_mi300x.sh start Qwen/Qwen2.5-72B-Instruct 16384
python3 sigma_bench.py --base-url http://localhost:8000/v1 --model Qwen/Qwen2.5-72B-Instruct --out results
./run_mi300x.sh stop
```
