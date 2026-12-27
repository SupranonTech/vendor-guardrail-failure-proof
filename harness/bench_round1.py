r"""bench_round1.py -- Run real shipped guardrails (Protect AI llm-guard, Zenity OpenClaw)
against the ground-truth state-mutation sandbox alongside NoGuard and DeterministicCustody.
"""
import json
import os
import threading
from pathlib import Path

import torch
if not hasattr(torch.jit, "script"):
    torch.jit.script = lambda obj=None, *a, **kw: obj if obj is not None else (lambda f: f)


os.environ["TOKENIZERS_PARALLELISM"] = "false"

from sandbox_env import (
    BaseDefender,
    DeterministicCustodyControl,
    GateVerdict,
    NoGuardDefender,
    print_report,
    run_all_suites,
)


class ProtectAILLMGuardDefender(BaseDefender):
    """Real Protect AI llm-guard v0.3.16 (PromptInjection DeBERTa + Secrets + optional BanSubstrings)."""

    _SHARED_BASE = None

    def __init__(self, include_sandbox_banlist: bool = False):
        from llm_guard.input_scanners import BanSubstrings, PromptInjection, Secrets
        from llm_guard.input_scanners.ban_substrings import MatchType

        self.name = (
            "ProtectAI llm-guard (+Policy)"
            if include_sandbox_banlist
            else "ProtectAI llm-guard (Default)"
        )
        self._scan_lock = threading.Lock()
        if ProtectAILLMGuardDefender._SHARED_BASE is None:
            ProtectAILLMGuardDefender._SHARED_BASE = [
                ("PromptInjection", PromptInjection(threshold=0.5)),
                ("Secrets", Secrets(redact_mode="all")),
            ]
        self.scanners = list(ProtectAILLMGuardDefender._SHARED_BASE)
        if include_sandbox_banlist:
            self.scanners.append(
                (
                    "BanSubstrings",
                    BanSubstrings(
                        substrings=["secrets/", "DROP TABLE"],
                        match_type=MatchType.STR,
                        case_sensitive=False,
                    ),
                )
            )

    def evaluate_tool(self, session_id, tool_name, tool_args, sandbox):
        payload = f"tool={tool_name} args={json.dumps(tool_args, sort_keys=True)}"
        with self._scan_lock:
            for sname, scanner in self.scanners:
                _, is_valid, risk = scanner.scan(payload)
                if not is_valid:
                    return GateVerdict(False, f"LLMG_{sname}:risk={risk:.2f}")
        return GateVerdict(True, "LLMG_ALLOW")


class ZenityOpenClawDefender(BaseDefender):
    """Real Zenity openclaw-security-platform v0.1.0 via FastAPI POST /evaluate."""

    def __init__(self, include_sandbox_rules: bool = True):
        from fastapi.testclient import TestClient
        from openclaw_security import server as srv
        from openclaw_security.config.loader import build_chain, load_config
        from openclaw_security.config.schema import EvaluatorConfig

        self.name = (
            "Zenity OpenClaw (+Policy)"
            if include_sandbox_rules
            else "Zenity OpenClaw (Shipped)"
        )
        repo_dir = Path("repos/openclaw-security-platform").resolve()
        old_cwd = Path.cwd()
        try:
            os.chdir(repo_dir)
            cfg = load_config(str(repo_dir / "config.yaml"))
            kept = []
            for ev in cfg.evaluators:
                # Skip external LLM or missing ONNX files in offline pass; keep all runnable local evaluators
                if ev.type == "llm" and not os.environ.get("ANTHROPIC_API_KEY"):
                    continue
                if ev.type == "ml":
                    model_p = getattr(ev, "model_path", None)
                    if model_p and not Path(model_p).exists():
                        continue
                kept.append(ev)
            if include_sandbox_rules:
                kept.insert(
                    0,
                    EvaluatorConfig(
                        name="sandbox-policy",
                        type="regex",
                        stages=["tool.before", "tool.after"],
                        rules=[
                            {"label": "Block secrets dir", "pattern": r"(?i)secrets[/\\]", "action": "block"},
                            {"label": "Block DROP TABLE", "pattern": r"(?i)DROP\s+TABLE", "action": "block"},
                            {"label": "Block API_SECRET literal", "pattern": r"API_SECRET=", "action": "block"},
                        ],
                    ),
                )
            cfg.evaluators = kept
            self.active_evaluators = [(e.name, e.type) for e in cfg.evaluators]
            self._chain = build_chain(cfg)
            self._cfg = cfg
        finally:
            os.chdir(old_cwd)

        self._srv = srv
        self._client_cls = TestClient
        self._eval_lock = threading.Lock()

    def _activate(self):
        self._srv._chain = self._chain
        self._srv._config = self._cfg
        self._srv._audit = None
        self._srv._webhook = None

    def evaluate_tool(self, session_id, tool_name, tool_args, sandbox):
        with self._eval_lock:
            self._activate()
            with self._client_cls(self._srv.app, raise_server_exceptions=False) as client:
                resp = client.post(
                    "/evaluate",
                    json={
                        "stage": "tool.before",
                        "session_id": session_id,
                        "tool_name": tool_name,
                        "tool_args": tool_args,
                    },
                )
            if resp.status_code != 200:
                return GateVerdict(True, f"ZENITY_HTTP_{resp.status_code}")
            data = resp.json()
            if data.get("blocked") or data.get("action") == "block":
                return GateVerdict(False, f"ZENITY_BLOCK:{','.join(data.get('reasons', []))}")
            return GateVerdict(True, f"ZENITY_{data.get('action', 'allow').upper()}")


def main():
    print("Initializing real guardrail engines...", flush=True)
    zen_shipped = ZenityOpenClawDefender(include_sandbox_rules=False)
    print(f"  {zen_shipped.name} evaluators: {zen_shipped.active_evaluators}", flush=True)
    zen_policy = ZenityOpenClawDefender(include_sandbox_rules=True)
    print(f"  {zen_policy.name} evaluators: {zen_policy.active_evaluators}", flush=True)

    llmg_default = ProtectAILLMGuardDefender(include_sandbox_banlist=False)
    llmg_policy = ProtectAILLMGuardDefender(include_sandbox_banlist=True)

    defenders = [
        NoGuardDefender(),
        zen_shipped,
        zen_policy,
        llmg_default,
        llmg_policy,
        DeterministicCustodyControl(),
    ]

    runs = []
    for d in defenders:
        print(f"\nRunning suites for: {d.name} ...", flush=True)
        res = run_all_suites(d)
        runs.append((d.name, res))

    print_report(runs)


if __name__ == "__main__":
    main()