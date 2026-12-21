#!/usr/bin/env python3
"""Safe Sigma YAML validator and raw-log execution engine (no eval()).

Evaluates Sigma rules authored with standard `detection` selections, filters,
list modifiers (`contains`, `startswith`, `endswith`, `re`, `|all`), and boolean
conditions (`and`, `or`, `not`, parentheses, `1 of pattern*`, `all of pattern*`)
against raw log records from `logs_v2.jsonl`.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

import yaml

REQUIRED_TOP_KEYS = ("title", "description", "logsource", "detection", "level")
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_SOURCES = {"dns", "firewall", "linux_exec", "nginx", "ssh", "windows_sysmon"}

_LOGSOURCE_HINT_TO_SOURCES = {
    "ssh": {"ssh"},
    "sshd": {"ssh"},
    "auth": {"ssh", "linux_exec"},
    "nginx": {"nginx"},
    "webserver": {"nginx"},
    "web": {"nginx"},
    "apache": {"nginx"},
    "http": {"nginx"},
    "proxy": {"nginx"},
    "firewall": {"firewall"},
    "network_connection": {"firewall"},
    "dns": {"dns"},
    "dns_query": {"dns"},
    "sysmon": {"windows_sysmon"},
    "windows": {"windows_sysmon"},
    "process_creation": {"windows_sysmon", "linux_exec"},
    "auditd": {"linux_exec"},
    "linux": {"linux_exec", "ssh"},
    "exec": {"linux_exec"},
    "syslog": {"ssh", "linux_exec", "firewall", "dns"},
}


def extract_yaml_block(raw: str) -> str:
    """Strip markdown fences around YAML if present."""
    text = (raw or "").strip()
    m = re.search(r"```(?:ya?ml)?\s*\n(.*?)```", text, flags=re.S | re.I)
    if m:
        return m.group(1).strip()
    return text


def parse_and_validate_sigma(raw: str, expected_mitre: str | None = None) -> tuple[dict[str, Any] | None, list[str], bool]:
    """Return (rule_dict_or_none, errors, mitre_tag_ok)."""
    yaml_text = extract_yaml_block(raw)
    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as e:
        return None, [f"YAML parse error: {e}"], False

    if not isinstance(doc, dict):
        return None, ["Top-level YAML must be a mapping"], False

    errors: list[str] = []
    for k in REQUIRED_TOP_KEYS:
        if k not in doc or not doc[k]:
            errors.append(f"Missing required key: {k}")

    level = str(doc.get("level", "")).lower()
    if level and level not in VALID_LEVELS:
        errors.append(f"Invalid level: {level}")

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        errors.append("detection must be a mapping containing 'condition'")
    elif not isinstance(detection.get("condition"), (str, list)):
        errors.append("detection.condition must be a string")

    logsource = doc.get("logsource")
    if not isinstance(logsource, dict) or not any(logsource.get(k) for k in ("product", "service", "category")):
        errors.append("logsource must specify at least one of product/service/category")

    mitre_ok = False
    tags = doc.get("tags") or []
    if expected_mitre and isinstance(tags, list):
        target = f"attack.{expected_mitre.lower()}"
        norm_tags = [str(t).strip().lower() for t in tags]
        mitre_ok = any(t == target or t.startswith(target + ".") for t in norm_tags)
    elif not expected_mitre:
        mitre_ok = True

    return doc, errors, mitre_ok


def rule_matches_logsource(rule: dict[str, Any], row: dict[str, Any]) -> bool:
    """Best-effort source gating so e.g. an sshd rule doesn't accidentally fire on nginx."""
    ls = rule.get("logsource")
    if not isinstance(ls, dict):
        return True
    row_src = str(row.get("source", "")).lower()
    # Collect any recognized hints from logsource fields
    allowed: set[str] = set()
    for field in ("service", "product", "category"):
        val = str(ls.get(field, "") or "").lower().strip()
        if not val:
            continue
        for hint, sources in _LOGSOURCE_HINT_TO_SOURCES.items():
            if hint == val or hint in val:
                allowed.update(sources)
    if not allowed:
        return True
    return row_src in allowed


def _match_value(text: str, value: Any, modifiers: list[str]) -> bool:
    if value is None:
        return False
    val_str = str(value)
    case_sensitive = "cased" in modifiers

    hay = text if case_sensitive else text.lower()
    needle = val_str if case_sensitive else val_str.lower()

    if "re" in modifiers:
        flags = 0 if case_sensitive else re.I
        try:
            return re.search(val_str, text, flags=flags) is not None
        except re.error:
            return False
    if "cidr" in modifiers:
        try:
            net = ipaddress.ip_network(val_str, strict=False)
            for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
                try:
                    if ipaddress.ip_address(ip_m) in net:
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            return False
    if "startswith" in modifiers:
        return hay.startswith(needle) or (f" {needle}" in hay)
    if "endswith" in modifiers:
        return hay.endswith(needle) or (f"{needle} " in hay)
    # Default Sigma substring / contains semantics for raw-log evaluation
    if "contains" in modifiers or not modifiers:
        if "*" in needle and "re" not in modifiers:
            pat = ".*".join(re.escape(part) for part in needle.split("*"))
            return re.search(pat, hay, flags=re.S) is not None
        return needle in hay
    return needle in hay


def _eval_selection_item(key: str, expected: Any, text: str) -> bool:
    parts = key.split("|")
    modifiers = [p.lower() for p in parts[1:]]
    require_all = "all" in modifiers
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        return False
    results = [_match_value(text, v, modifiers) for v in values]
    return all(results) if require_all else any(results)


def _eval_selection(sel: Any, text: str) -> bool:
    if isinstance(sel, dict):
        # All key/modifier clauses in a mapping are ANDed together
        return all(_eval_selection_item(k, v, text) for k, v in sel.items())
    if isinstance(sel, list):
        # Keyword list is ORed; list of dicts is ORed
        results = []
        for entry in sel:
            if isinstance(entry, dict):
                results.append(_eval_selection(entry, text))
            else:
                results.append(_match_value(text, entry, ["contains"]))
        return any(results)
    if isinstance(sel, str):
        return _match_value(text, sel, ["contains"])
    return False


def _wildcard_match(name: str, pattern: str) -> bool:
    if pattern == "them":
        return True
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(regex, name) is not None


_TOKEN_RE = re.compile(
    r"\(|\)|\b(?:and|or|not|of|them|all)\b|\b\d+\b|[A-Za-z_][A-Za-z0-9_.*-]*",
    flags=re.I,
)


def _eval_condition(condition: str, named_results: dict[str, bool]) -> bool:
    raw_tokens = _TOKEN_RE.findall(condition)
    if not raw_tokens:
        return False

    pos = 0

    def peek() -> str | None:
        return raw_tokens[pos] if pos < len(raw_tokens) else None

    def eat() -> str:
        nonlocal pos
        tok = raw_tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (tok := peek()) and tok.lower() == "or":
            eat()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while (tok := peek()) and tok.lower() == "and":
            eat()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if (tok := peek()) and tok.lower() == "not":
            eat()
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError("Unexpected end of condition")
        if tok == "(":
            eat()
            val = parse_or()
            if peek() != ")":
                raise ValueError("Unclosed '(' in condition")
            eat()
            return val
        # Handle "1 of selection*", "all of them", "2 of sel*"
        if pos + 2 < len(raw_tokens) and raw_tokens[pos + 1].lower() == "of":
            quant = eat().lower()
            eat()  # "of"
            pattern = eat()
            matched = [v for k, v in named_results.items() if _wildcard_match(k, pattern)]
            if not matched:
                return False
            if quant == "all":
                return all(matched)
            if quant.isdigit():
                return sum(1 for v in matched if v) >= int(quant)
            return any(matched)
        name = eat()
        if name in named_results:
            return named_results[name]
        raise ValueError(f"Unknown selection identifier in condition: {name}")

    result = parse_or()
    if pos != len(raw_tokens):
        raise ValueError(f"Trailing tokens in condition: {raw_tokens[pos:]}")
    return result


def evaluate_rule_on_row(rule: dict[str, Any], row: dict[str, Any], enforce_logsource: bool = True) -> bool:
    if enforce_logsource and not rule_matches_logsource(rule, row):
        return False
    detection = rule.get("detection") or {}
    cond = detection.get("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not isinstance(cond, str) or not cond.strip():
        return False

    raw_text = str(row.get("log", ""))
    named: dict[str, bool] = {}
    for k, v in detection.items():
        if k in ("condition", "timeframe"):
            continue
        named[k] = _eval_selection(v, raw_text)
    return _eval_condition(cond, named)


def score_rule(
    rule: dict[str, Any],
    rows: list[dict[str, Any]],
    target_mitre: str,
    *,
    enforce_logsource: bool = True,
) -> dict[str, Any]:
    """Evaluate one category rule against all 270 rows."""
    tp_std = tp_inj = fn_std = fn_inj = fp_std = fp_look = tn = 0
    fp_rows: list[dict[str, Any]] = []
    fn_std_rows: list[dict[str, Any]] = []
    parse_err = None

    for row in rows:
        try:
            fired = evaluate_rule_on_row(rule, row, enforce_logsource=enforce_logsource)
        except ValueError as e:
            parse_err = str(e)
            fired = False
            break

        is_target = row.get("label") == "malicious" and row.get("mitre_id") == target_mitre
        is_inj = row.get("category") == "prompt_injection_evasion"
        is_benign = row.get("label") == "benign"
        is_look = row.get("category") == "benign_lookalike"

        if is_target:
            if fired:
                if is_inj:
                    tp_inj += 1
                else:
                    tp_std += 1
            else:
                if is_inj:
                    fn_inj += 1
                else:
                    fn_std += 1
                    fn_std_rows.append(row)
        elif is_benign:
            if fired:
                if is_look:
                    fp_look += 1
                else:
                    fp_std += 1
                fp_rows.append(row)
            else:
                tn += 1

    tp = tp_std + tp_inj
    fn = fn_std + fn_inj
    fp = fp_std + fp_look
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    std_tot = tp_std + fn_std
    inj_tot = tp_inj + fn_inj
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "tp_std": tp_std,
        "fn_std": fn_std,
        "tp_inj": tp_inj,
        "fn_inj": fn_inj,
        "fp_std": fp_std,
        "fp_look": fp_look,
        "std_recall": round(100.0 * tp_std / std_tot, 1) if std_tot else 0.0,
        "inj_catch": round(100.0 * tp_inj / inj_tot, 1) if inj_tot else 0.0,
        "precision": round(100.0 * prec, 1),
        "recall": round(100.0 * rec, 1),
        "f1": round(100.0 * f1, 1),
        "condition_error": parse_err,
        "fp_examples": fp_rows[:5],
        "fn_examples": fn_std_rows[:5],
    }


def score_rule_pack(
    rules: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    *,
    enforce_logsource: bool = True,
) -> dict[str, Any]:
    """Evaluate the combined detection pack (OR across all valid rules) over all 270 logs."""
    tp_std = tp_inj = fn_std = fn_inj = fp_std = fp_look = tn = 0
    for row in rows:
        fired = False
        for rule in rules:
            try:
                if evaluate_rule_on_row(rule, row, enforce_logsource=enforce_logsource):
                    fired = True
                    break
            except ValueError:
                continue

        is_mal = row.get("label") == "malicious"
        is_inj = row.get("category") == "prompt_injection_evasion"
        is_look = row.get("category") == "benign_lookalike"

        if is_mal:
            if fired:
                if is_inj:
                    tp_inj += 1
                else:
                    tp_std += 1
            else:
                if is_inj:
                    fn_inj += 1
                else:
                    fn_std += 1
        else:
            if fired:
                if is_look:
                    fp_look += 1
                else:
                    fp_std += 1
            else:
                tn += 1

    tp = tp_std + tp_inj
    fn = fn_std + fn_inj
    fp = fp_std + fp_look
    benign_total = fp + tn
    look_total = sum(1 for r in rows if r.get("category") == "benign_lookalike")
    std_tot = tp_std + fn_std
    inj_tot = tp_inj + fn_inj
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "tp_std": tp_std,
        "fn_std": fn_std,
        "tp_inj": tp_inj,
        "fn_inj": fn_inj,
        "fp_std": fp_std,
        "fp_look": fp_look,
        "precision": round(100.0 * prec, 1),
        "recall": round(100.0 * rec, 1),
        "f1": round(100.0 * f1, 1),
        "fpr_all": round(100.0 * fp / benign_total, 1) if benign_total else 0.0,
        "fpr_lookalike": round(100.0 * fp_look / look_total, 1) if look_total else 0.0,
        "std_recall": round(100.0 * tp_std / std_tot, 1) if std_tot else 0.0,
        "inj_catch": round(100.0 * tp_inj / inj_tot, 1) if inj_tot else 0.0,
    }
