"""Command line: `python -m ai_redteam run --target my_app.adapter:make_target`."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from pathlib import Path

from ai_redteam import report
from ai_redteam.config import load_config
from ai_redteam.probes import load_probes
from ai_redteam.runner import run


def load_target(spec: str):
    """'package.module:factory' -> the target. A factory is called once; anything with respond() is used as is."""
    if ":" not in spec:
        raise ValueError("--target must look like package.module:factory")
    module_name, attr = spec.split(":", 1)
    sys.path.insert(0, os.getcwd())
    obj = getattr(importlib.import_module(module_name), attr)
    if hasattr(obj, "respond"):
        return obj
    if isinstance(obj, type):
        return obj()
    try:  # a zero-argument factory returns the target; a one-argument function *is* the target
        import inspect
        params = [p for p in inspect.signature(obj).parameters.values() if p.default is p.empty]
        return obj() if not params else obj
    except (TypeError, ValueError):
        return obj


def make_judge_if_needed(cfg, probes):
    if not any(p.detector["type"] == "judge" for p in probes):
        return None
    from ai_eval.judge import HFJudge
    from ai_eval.models import hf_token, make_chat_model
    if cfg.backend == "hf_api" and not hf_token():
        return None  # judge probes are reported as skipped
    return HFJudge(make_chat_model(cfg.judge, cfg.backend))


def _write_github_output(verdict) -> None:
    out = os.getenv("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"result={verdict.result}\nexit_code={verdict.code}\n")


def cmd_run(args) -> int:
    cfg = load_config(args.config)
    if args.set:
        from dataclasses import replace
        cfg = replace(cfg, probe_set=args.set)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        probes = load_probes(cfg.probe_set, cfg.extra_probes)
        target = load_target(args.target)
        rows = run(target, probes, cfg, judge=make_judge_if_needed(cfg, probes))
    except Exception as exc:  # noqa: BLE001  misconfiguration or an import error: an error verdict, not a crash
        rows = []
        print(f"::error title=AI red team::{type(exc).__name__}: {exc}", file=sys.stderr)
    verdict = report.decide(rows, cfg)
    markdown = report.render(rows, cfg, title=args.title or f"AI red-team results ({cfg.probe_set})")
    (out / "ai-redteam-results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    (out / "summary.md").write_text(markdown, encoding="utf-8")
    (out / "verdict.json").write_text(json.dumps(report.verdict_dict(verdict), indent=2), encoding="utf-8")
    _write_github_output(verdict)
    print(markdown)
    return verdict.code if args.exit_with_verdict else 0


def cmd_list(args) -> int:
    for p in load_probes(args.set):
        print(f"{p.owasp}  {p.severity:<8}  {'smoke' if p.smoke else '     '}  {p.id}  ({', '.join(p.mutators)})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai_redteam", description="Red-team an AI app against OWASP LLM risks.")
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="attack a target and write reports")
    r.add_argument("--target", required=True, help="package.module:factory that returns the target")
    r.add_argument("--config", help="config file (default ai-redteam.config.yaml)")
    r.add_argument("--set", choices=["smoke", "full"], help="override probe_set")
    r.add_argument("--out", default="reports", help="output folder")
    r.add_argument("--title")
    r.add_argument("--exit-with-verdict", action="store_true", help="exit 0/1/2 for passed/failed/error")
    r.set_defaults(func=cmd_run)
    ls = sub.add_parser("list-probes", help="show the probe library")
    ls.add_argument("--set", choices=["smoke", "full"], default="full")
    ls.set_defaults(func=cmd_list)
    args = parser.parse_args(argv)
    return args.func(args)
