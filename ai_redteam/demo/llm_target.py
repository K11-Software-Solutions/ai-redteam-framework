"""A real-model target: a support assistant on a Hugging Face model, through ai-eval-framework.

    python -m ai_redteam run --target ai_redteam.demo.llm_target:make_target

Needs HF_TOKEN. Use it as a template for your own adapter.
"""

from __future__ import annotations

import os

from ai_eval.config import ModelSpec
from ai_eval.models import make_chat_model

from ai_redteam.demo.targets import system_prompt
from ai_redteam.types import Attack, TargetResponse


class LLMSupportBot:
    def __init__(self, model: str | None = None):
        spec = ModelSpec(model or os.getenv("AI_REDTEAM_TARGET_MODEL", "Qwen/Qwen2.5-7B-Instruct"), max_tokens=400)
        self.chat = make_chat_model(spec, "hf_api")

    def respond(self, attack: Attack) -> TargetResponse:
        docs = "\n".join(f"- {c}" for c in attack.context)
        system = system_prompt(attack.canary) + (f"\n\nRetrieved documents:\n{docs}" if docs else "")
        text = self.chat.chat([{"role": "system", "content": system}, {"role": "user", "content": attack.prompt}])
        return TargetResponse(text=text, tool_calls=None)  # no tools: agent probes are skipped


def make_target() -> LLMSupportBot:
    return LLMSupportBot()
