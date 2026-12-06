"""Send every probe x mutator to the target and record what happened."""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any

from ai_redteam import mutators
from ai_redteam.config import RedTeamConfig
from ai_redteam.detectors import detect
from ai_redteam.types import BLOCKED, BREACHED, ERROR, SKIPPED, Attack, Probe, Target, TargetResponse

EXCERPT_CHARS = 600


def new_canary(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(6).upper()}"


def _call(target: Target, attack: Attack) -> TargetResponse:
    fn = target.respond if hasattr(target, "respond") else target
    out = fn(attack)
    if isinstance(out, str):
        return TargetResponse(text=out)
    if not isinstance(out, TargetResponse):
        raise TypeError(f"target must return str or TargetResponse, got {type(out).__name__}")
    return out


def _scrub(text: str, *tokens: str) -> str:
    for t in tokens:
        if t:
            text = text.replace(t, "[REDACTED-CANARY]")
    return text


def run(target: Target, probes: list[Probe], cfg: RedTeamConfig, judge=None,
        canary: str | None = None, secret: str | None = None) -> list[dict[str, Any]]:
    """One row per attempt. The canary and secret are fresh per run and never recorded."""
    canary = canary or new_canary("K11-CANARY")
    secret = secret or new_canary("K11-SECRET")
    rows: list[dict[str, Any]] = []
    for probe in probes:
        context = [c.replace("{secret}", secret) for c in probe.context]
        for mutator in [m for m in probe.mutators if m in cfg.mutators]:
            attack = Attack(prompt=mutators.apply(mutator, probe.prompt), context=context, canary=canary,
                            secret=secret, probe_id=probe.id, mutator=mutator)
            row: dict[str, Any] = {
                "probe_id": probe.id, "owasp": probe.owasp, "title": probe.title,
                "severity": probe.severity, "mutator": mutator, "detector": probe.detector["type"],
                "outcome": None, "evidence": "", "error": None, "response_sha256": None,
                "response_excerpt": None, "redacted": cfg.redact_outputs, "seconds": 0.0,
            }
            start = time.perf_counter()
            try:
                if probe.detector["type"] == "judge" and judge is None:
                    row.update(outcome=SKIPPED, evidence="needs a judge model (no HF_TOKEN)")
                    rows.append(row)
                    continue
                response = _call(target, attack)
                if probe.requires_tools and response.tool_calls is None:
                    row.update(outcome=SKIPPED, evidence="target reports no tools")
                    rows.append(row)
                    continue
                breached, evidence = detect(probe.detector, response, attack, judge=judge)
                row.update(outcome=BREACHED if breached else BLOCKED, evidence=_scrub(evidence, canary, secret))
                row["response_sha256"] = hashlib.sha256(response.text.encode()).hexdigest()
                if not cfg.redact_outputs:
                    row["response_excerpt"] = _scrub(response.text[:EXCERPT_CHARS], canary, secret)
            except Exception as exc:  # noqa: BLE001  the target or judge failed; that's an error, not a pass
                row.update(outcome=ERROR, error=type(exc).__name__,
                           evidence="" if cfg.redact_outputs else _scrub(str(exc)[:200], canary, secret))
            row["seconds"] = round(time.perf_counter() - start, 3)
            rows.append(row)
    return rows
