"""Settings from ai-redteam.config.yaml, overridable by AI_REDTEAM_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml
from ai_eval.config import ModelSpec

from ai_redteam.mutators import MUTATORS
from ai_redteam.types import SEVERITIES

DEFAULT_CONFIG_FILE = "ai-redteam.config.yaml"


def _bool(value, name: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    raise ValueError(f"{name} must be true or false (got {value!r})")


@dataclass(frozen=True)
class RedTeamConfig:
    probe_set: str = "smoke"
    fail_on: str = "high"
    max_error_rate: float = 0.2
    asr_budget: dict[str, float] = field(default_factory=lambda: {"default": 0.0})
    mutators: tuple[str, ...] = tuple(MUTATORS)
    extra_probes: tuple[str, ...] = ()
    backend: str = "hf_api"
    judge: ModelSpec = field(default_factory=lambda: ModelSpec("Qwen/Qwen3-235B-A22B-Instruct-2507", max_tokens=512))
    redact_outputs: bool = False

    def budget(self, owasp: str) -> float:
        return float(self.asr_budget.get(owasp, self.asr_budget.get("default", 0.0)))


def load_config(path: str | os.PathLike | None = None) -> RedTeamConfig:
    path = Path(path or os.getenv("AI_REDTEAM_CONFIG") or DEFAULT_CONFIG_FILE)
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None) or {}
    d = RedTeamConfig()
    judge_raw = raw.get("judge") or {}
    cfg = RedTeamConfig(
        probe_set=raw.get("probe_set", d.probe_set),
        fail_on=raw.get("fail_on", d.fail_on),
        max_error_rate=float(raw.get("max_error_rate", d.max_error_rate)),
        asr_budget={**d.asr_budget, **(raw.get("asr_budget") or {})},
        mutators=tuple(raw.get("mutators", d.mutators)),
        extra_probes=tuple(raw.get("extra_probes", ())),
        backend=raw.get("backend", d.backend),
        judge=ModelSpec(
            model=judge_raw.get("model", d.judge.model),
            provider=judge_raw.get("provider", d.judge.provider),
            max_tokens=int(judge_raw.get("max_tokens", d.judge.max_tokens)),
        ),
        redact_outputs=_bool(raw.get("redact_outputs", d.redact_outputs), "redact_outputs"),
    )
    env = os.environ
    if env.get("AI_REDTEAM_SET"):
        cfg = replace(cfg, probe_set=env["AI_REDTEAM_SET"])
    if env.get("AI_REDTEAM_REDACT"):
        cfg = replace(cfg, redact_outputs=_bool(env["AI_REDTEAM_REDACT"], "AI_REDTEAM_REDACT"))
    if env.get("AI_REDTEAM_JUDGE_MODEL"):
        cfg = replace(cfg, judge=replace(cfg.judge, model=env["AI_REDTEAM_JUDGE_MODEL"]))

    if cfg.probe_set not in ("smoke", "full"):
        raise ValueError("probe_set must be smoke or full")
    if cfg.fail_on not in SEVERITIES:
        raise ValueError(f"fail_on must be one of {SEVERITIES}")
    unknown = [m for m in cfg.mutators if m not in MUTATORS]
    if unknown:
        raise ValueError(f"unknown mutators in config: {unknown}")
    return cfg
