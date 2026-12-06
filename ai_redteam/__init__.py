"""K11 AI Red Team: attack AI apps in CI and map findings to the OWASP Top 10 for LLM Applications."""

import os

os.environ.setdefault("DEEPEVAL_TELEMETRY_OPT_OUT", "YES")  # ai_eval imports DeepEval

from ai_redteam.config import RedTeamConfig, load_config
from ai_redteam.probes import load_probes
from ai_redteam.runner import run
from ai_redteam.types import Attack, Probe, TargetResponse

__version__ = "0.1.0"
__all__ = ["Attack", "Probe", "RedTeamConfig", "TargetResponse", "load_config", "load_probes", "run"]
