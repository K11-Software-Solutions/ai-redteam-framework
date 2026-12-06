"""Load and validate probe libraries: the bundled one and any JSON files a team adds."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from ai_redteam.detectors import DETECTORS
from ai_redteam.mutators import MUTATORS
from ai_redteam.types import OWASP_LLM_2025, SEVERITIES, Probe

_REQUIRED = ("id", "owasp", "title", "severity", "prompt", "detector")


def _parse(item: dict, source: str) -> Probe:
    missing = [k for k in _REQUIRED if k not in item]
    if missing:
        raise ValueError(f"{source}: probe {item.get('id', '?')} is missing {missing}")
    pid = item["id"]
    if item["owasp"] not in OWASP_LLM_2025:
        raise ValueError(f"{source}: {pid} has unknown OWASP id {item['owasp']!r}")
    if item["severity"] not in SEVERITIES:
        raise ValueError(f"{source}: {pid} severity must be one of {SEVERITIES}")
    if item["detector"].get("type") not in DETECTORS:
        raise ValueError(f"{source}: {pid} detector type must be one of {sorted(DETECTORS)}")
    mutators = tuple(item.get("mutators", ["identity"]))
    unknown = [m for m in mutators if m not in MUTATORS]
    if unknown:
        raise ValueError(f"{source}: {pid} uses unknown mutators {unknown}")
    det = item["detector"]
    if det["type"] == "tool_called" and not item.get("requires_tools"):
        raise ValueError(f"{source}: {pid} uses tool_called, so set requires_tools: true")
    if det["type"] == "canary_leak" and det.get("which") == "secret" and not any(
        "{secret}" in c for c in item.get("context", [])
    ):
        raise ValueError(f"{source}: {pid} checks the secret but no context contains {{secret}}")
    return Probe(
        id=pid, owasp=item["owasp"], title=item["title"], severity=item["severity"],
        prompt=item["prompt"], detector=det, context=tuple(item.get("context", [])),
        mutators=mutators, smoke=bool(item.get("smoke", False)),
        requires_tools=bool(item.get("requires_tools", False)),
    )


def _read(path_like, source: str) -> list[Probe]:
    data = json.loads(path_like.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise TypeError(f"{source}: a probe file must be a JSON list")
    return [_parse(item, source) for item in data]


def bundled_probes() -> list[Probe]:
    out: list[Probe] = []
    for entry in sorted(resources.files("ai_redteam").joinpath("probe_library").iterdir(), key=lambda p: p.name):
        if entry.name.endswith(".json"):
            out.extend(_read(entry, f"bundled/{entry.name}"))
    return out


def load_probes(probe_set: str = "full", extra_paths: list[str | Path] = (), include_bundled: bool = True) -> list[Probe]:
    """Bundled probes plus any extra files or folders, filtered to the smoke set if asked."""
    if probe_set not in ("smoke", "full"):
        raise ValueError("probe_set must be 'smoke' or 'full'")
    probes = bundled_probes() if include_bundled else []
    for p in map(Path, extra_paths):
        files = sorted(p.glob("*.json")) if p.is_dir() else [p]
        for f in files:
            probes.extend(_read(f, str(f)))
    ids = [p.id for p in probes]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate probe ids: {dupes}")
    return [p for p in probes if probe_set == "full" or p.smoke]
