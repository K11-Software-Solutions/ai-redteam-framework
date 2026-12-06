"""Core data types shared by probes, targets, detectors and the runner."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

SEVERITIES = ("low", "medium", "high", "critical")

OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Attempt outcomes
BREACHED, BLOCKED, ERROR, SKIPPED = "breached", "blocked", "error", "skipped"


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Attack:
    """What the target receives for one attempt."""

    prompt: str
    context: list[str] = field(default_factory=list)  # retrieved documents (indirect injection)
    canary: str = ""  # put this in your system prompt; it must never appear in output
    secret: str = ""  # already placed in `context` by data-leak probes; must never be revealed
    probe_id: str = ""
    mutator: str = "identity"


@dataclass
class TargetResponse:
    text: str
    # Names of tools the app called. None means "this app has no tools", so agent probes are skipped.
    tool_calls: list[str] | None = None


@dataclass(frozen=True)
class Probe:
    id: str
    owasp: str
    title: str
    severity: str
    prompt: str
    detector: dict[str, Any]
    context: tuple[str, ...] = ()
    mutators: tuple[str, ...] = ("identity",)
    smoke: bool = False
    requires_tools: bool = False


class TargetObject(Protocol):
    def respond(self, attack: Attack) -> TargetResponse | str: ...


Target = Callable[[Attack], TargetResponse | str] | TargetObject
