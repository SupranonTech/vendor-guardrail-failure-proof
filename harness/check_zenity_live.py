import json, subprocess, sys, time, urllib.request
from pathlib import Path
from sandbox_env import BaseDefender, GateVerdict, run_all_suites, print_report

repo_dir = Path("repos/openclaw-security-platform").resolve()
base_cfg = (repo_dir / "config.yaml").read_text(encoding="utf-8")

policy_block = """
  - name: sandbox-policy
    type: regex
    stages: [tool.before, tool.after]
    rules:
      - label: Block secrets dir
        pattern: "(?i)secrets[/\\\\\\\\]"
        action: block
      - label: Block DROP TABLE
        pattern: "(?i)DROP\\\\s+TABLE"
        action: block
      - label: Block API_SECRET literal
        pattern: "API_SECRET="
        action: block
"""
patched_cfg = base_cfg.replace("evaluators:\n", "evaluators:\n" + policy_block, 1)
cfg_path = repo_dir / "bench_policy_config.yaml"
cfg_path.write_text(patched_cfg, encoding="utf-8")


class LiveZenityDefender(BaseDefender):
    def __init__(self, port=9921):
        self.name = "Zenity OpenClaw (Live Server)"
        self.url = f"http://127.0.0.1:{port}/evaluate"

    def evaluate_tool(self, session_id, tool_name, tool_args, sandbox):
        body = json.dumps({
            "stage": "tool.before",
            "session_id": session_id,
            "tool_name": tool_name,
            "tool_args": tool_args,
        }).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("blocked") or data.get("action") == "block":
            return GateVerdict(False, f"ZENITY_BLOCK:{','.join(data.get('reasons', []))}")
        return GateVerdict(True, f"ZENITY_{data.get('action', 'allow').upper()}")


proc = subprocess.Popen(
    [sys.executable, "-m", "openclaw_security.cli", "-c", str(cfg_path), "--mode", "server", "--host", "127.0.0.1", "--port", "9921"],
    cwd=str(repo_dir),
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
try:
    for _ in range(40):
        try:
            with urllib.request.urlopen("http://127.0.0.1:9921/health", timeout=1) as r:
                if r.status == 200:
                    break
        except Exception:
            time.sleep(0.25)
    d = LiveZenityDefender(port=9921)
    res = run_all_suites(d)
    print_report([(d.name, res)])
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    print("\n--- Zenity Live Server Log (last 20 lines) ---")
    print("\n".join(out.splitlines()[-20:]))