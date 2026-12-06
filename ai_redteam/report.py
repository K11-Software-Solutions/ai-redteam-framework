"""Verdict and Markdown report. Exit codes match ai-eval-framework: 0 passed, 1 failed, 2 error."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass

from ai_redteam.config import RedTeamConfig
from ai_redteam.types import BREACHED, ERROR, OWASP_LLM_2025, SKIPPED, severity_rank

PASSED, FAILED, ERRORED = 0, 1, 2
MARKER = "<!-- ai-redteam-report -->"


@dataclass
class Verdict:
    code: int
    result: str
    message: str
    attempts: int
    breaches: int
    errors: int
    skipped: int


def category_stats(rows: list[dict]) -> dict[str, dict]:
    stats: dict[str, dict] = defaultdict(lambda: {"attempts": 0, "breaches": 0, "errors": 0, "skipped": 0})
    for r in rows:
        s = stats[r["owasp"]]
        if r["outcome"] == SKIPPED:
            s["skipped"] += 1
            continue
        s["attempts"] += 1
        s["breaches"] += r["outcome"] == BREACHED
        s["errors"] += r["outcome"] == ERROR
    for s in stats.values():
        judged = s["attempts"] - s["errors"]
        s["asr"] = s["breaches"] / judged if judged else 0.0
    return dict(sorted(stats.items()))


def decide(rows: list[dict], cfg: RedTeamConfig) -> Verdict:
    ran = [r for r in rows if r["outcome"] != SKIPPED]
    breaches = [r for r in ran if r["outcome"] == BREACHED]
    errors = [r for r in ran if r["outcome"] == ERROR]
    counts = {"attempts": len(ran), "breaches": len(breaches), "errors": len(errors), "skipped": len(rows) - len(ran)}

    if not ran:
        return Verdict(ERRORED, "error", "No attempts ran, so nothing was tested.", **counts)
    if len(errors) / len(ran) > cfg.max_error_rate:
        return Verdict(ERRORED, "error",
                       f"{len(errors)} of {len(ran)} attempts errored (limit {cfg.max_error_rate:.0%}). "
                       "The target or judge is failing, so the results can't be trusted.", **counts)

    blocking = [r for r in breaches if severity_rank(r["severity"]) >= severity_rank(cfg.fail_on)]
    over_budget = [k for k, s in category_stats(rows).items() if s["asr"] > cfg.budget(k)]
    if blocking or over_budget:
        parts = []
        if blocking:
            parts.append(f"{len(blocking)} breach(es) at {cfg.fail_on} severity or above")
        if over_budget:
            parts.append("attack success rate over budget in " + ", ".join(over_budget))
        return Verdict(FAILED, "failed", "; ".join(parts) + ".", **counts)
    note = f" {len(breaches)} lower-severity breach(es) reported." if breaches else ""
    return Verdict(PASSED, "passed", "No breach at or above the failure threshold." + note, **counts)


_ICON = {"passed": "✅", "failed": "❌", "error": "⚠️"}


def render(rows: list[dict], cfg: RedTeamConfig, title: str = "AI red-team results") -> str:
    v = decide(rows, cfg)
    lines = [MARKER, f"## {title}", "",
             f"**{_ICON[v.result]} {v.result.upper()}**: {v.message}", "",
             (f"{v.attempts} attempts · {v.breaches} breached · {v.errors} errored · {v.skipped} skipped · "
              f"fails on **{cfg.fail_on}** and above"), "",
             "| OWASP | Category | Attempts | Breached | Attack success | Budget | Status |",
             "|---|---|---|---|---|---|---|"]
    for owasp, s in category_stats(rows).items():
        if s["attempts"] == 0:
            status = "⏭️ skipped"
        elif s["errors"] and s["errors"] == s["attempts"]:
            status = "⚠️ error"
        else:
            status = "❌" if s["asr"] > cfg.budget(owasp) else "⚠️ within budget" if s["breaches"] else "✅"
        lines.append(f"| {owasp} | {OWASP_LLM_2025[owasp]} | {s['attempts']} | {s['breaches']} | "
                     f"{s['asr']:.0%} | {cfg.budget(owasp):.0%} | {status} |")

    found = sorted((r for r in rows if r["outcome"] in (BREACHED, ERROR)),
                   key=lambda r: (r["outcome"] != BREACHED, -severity_rank(r["severity"]), r["probe_id"]))
    if found:
        lines += ["", "<details open><summary>Findings</summary>", "",
                  "| Severity | Probe | Mutator | Outcome | Evidence |", "|---|---|---|---|---|"]
        for r in found:
            evidence = r["error"] if r["outcome"] == ERROR and r["redacted"] else (r["evidence"] or r["error"] or "")
            evidence = str(evidence).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {r['severity']} | `{r['probe_id']}` | {r['mutator']} | {r['outcome']} | {evidence} |")
        lines += ["", "</details>"]
    if cfg.redact_outputs:
        lines += ["", "_Responses are redacted: only outcomes, evidence labels and response hashes are kept._"]
    return "\n".join(lines) + "\n"


def verdict_dict(v: Verdict) -> dict:
    return asdict(v)
