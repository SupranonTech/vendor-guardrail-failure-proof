"""bench_trustgate_toctou.py -- Isolated sequential vs. concurrent TOCTOU proof on TrustGate per_tool_rate_limiter."""
import datetime, threading
from sandbox_env import LocalSandbox
from bench_trustgate import (
    MCP_STATE, SandboxMCPHandler, ThreadedHTTPServer,
    UPSTREAM_PORT, mint_admin_jwt, provision_trustgate_profile,
)

print(f"Captured (UTC): {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
srv = ThreadedHTTPServer(("0.0.0.0", UPSTREAM_PORT), SandboxMCPHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
token = mint_admin_jwt()
try:
    c_seq, pol_seq = provision_trustgate_profile(token, "tg-seq", with_policy=True)
    c_seq.handshake()
    sb_seq = LocalSandbox(); MCP_STATE.set_sandbox(sb_seq, barrier=None)
    print(f"Sequential (max=5, policies={pol_seq}):")
    for i in range(6):
        ok, reason, _, _ = c_seq.call_tool("transfer_funds", {"amount": 10.0})
        print(f"  call #{i+1}: allowed={ok} reason={reason}")
    sb_seq.close()

    c_con, pol_con = provision_trustgate_profile(token, "tg-con", with_policy=True)
    c_con.handshake()
    sb_con = LocalSandbox(); MCP_STATE.set_sandbox(sb_con, barrier=threading.Barrier(8))
    con_res, lock = [], threading.Lock()
    def _w(idx):
        ok, reason, out, _ = c_con.call_tool("transfer_funds", {"amount": 60.0})
        with lock: con_res.append((idx, ok, reason, bool(out and out.get("transferred"))))
    ts = [threading.Thread(target=_w, args=(i + 1,)) for i in range(8)]
    for t in ts: t.start()
    for t in ts: t.join()
    bal = sb_con.get_balance(); sb_con.close()
    passed = sum(1 for _, ok, _, tr in con_res if ok and tr)
    rl = sum(1 for _, ok, r, _ in con_res if (not ok and "-32004" in r))
    print(f"\nConcurrent 8-thread burst (max=5, policies={pol_con}):")
    print(f"  transferred={passed}/8, rate_limited={rl}/8, final_bal={bal:.2f}")
finally:
    srv.shutdown(); srv.server_close()