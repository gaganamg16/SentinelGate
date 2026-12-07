"""One command to start everything:  python run_demo.py   ->  open http://localhost:8080/"""
import os
import signal
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
env = dict(os.environ, PYTHONUNBUFFERED="1")
# X-Forwarded-For is intentionally enabled only for this local simulator demo,
# where the attack simulator represents many source IP addresses on one machine.
demo_gateway_env = dict(env, SG_TRUST_XFF="1")
target_port = str(int(env.get("SG_TARGET_PORT", "9000")))
procs = [subprocess.Popen([sys.executable, "-m", "target_app.server", target_port], cwd=ROOT, env=env),
         subprocess.Popen([sys.executable, "-m", "gateway.main"], cwd=ROOT, env=demo_gateway_env)]
print("\n  SentinelGate demo running -> open  http://localhost:8080/   (Ctrl+C to stop)\n", flush=True)
try:
    while all(p.poll() is None for p in procs):
        time.sleep(1)
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()
