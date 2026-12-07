# SentinelGate 🛡️ — an adaptive API shield for "The Invisible Attack on APIs"

> **Problem:** companies cap APIs at 100 requests/min, yet smart attackers bypass the limit and crash the server.
> **Our answer:** stop *counting requests* and start *understanding behaviour*.

## Why a fixed limit fails (and we prove it)
| Attack | How it beats "100 req/min per IP" |
|---|---|
| **Distributed botnet** | 150 IPs × 60 req/min — every IP is under the limit, the server still dies |
| **Stealth low & slow** | 200 IPs × 1 req/5 s on the most expensive endpoints, rotating fake browser User-Agents |
| **Credential stuffing** | 100 IPs, a few password guesses each, never trips a counter |
| **Cost asymmetry** | 20 calls to `/report` hurt more than 500 calls to `/ping` — a request counter can't tell |

## How SentinelGate works (one reverse-proxy gateway, 5 layers)
```
 clients ──► [ SentinelGate ] ──► your API
               1 Cost-based budgets   (/report costs 40 points, /ping costs 1)
               2 Client fingerprint   (header order vs claimed User-Agent → catches spoofing)
               3 Behavioural ML       (Isolation Forest: timing regularity, endpoint entropy, error ratio…)
               4 Campaign clustering  (DBSCAN: 1,000 IPs acting alike = ONE attacker)
               5 Graduated response   (allow → tarpit → proof-of-work challenge → block/quarantine)
               + load-aware shedding: when the server is stressed, trusted users are served first
```
* **Humans are never punished first.** Suspicion earns a delay, then a ~50 ms proof-of-work puzzle (trivial for one person, expensive for a botnet that must pay it per identity), and only then a block.
* **Explainable:** every decision shows *why* ("robotic timing CV 0.04", "UA claims Chrome but header order is a script's", "member of campaign #2").
* **Auto incident report** (`/_sentinel/report`) and optional **Telegram alert** when a campaign is found.
* **No labelled attack data needed:** the model is trained on *synthetic normal human sessions* and flags what deviates.

## Run it (2 minutes)

**Security defaults:** `SG_TRUST_XFF` is off by default, so clients cannot choose their own IP by sending `X-Forwarded-For`. The local demo launcher enables it only for its own simulated multi-IP traffic. The dashboard and administrative endpoints are restricted to localhost; the `/api/` gateway remains available to API clients.
```bash
pip install -r requirements.txt        # only numpy + scikit-learn; everything else is Python stdlib
python run_demo.py                     # starts target API (:9000) + SentinelGate (:8080)
# open http://localhost:8080/
```
### Live demo script (5 min)
1. Click **+ Legit users** → green traffic, ~50 ms latency.
2. Click **Naive limiter**, then **Botnet 150 IPs** → server queue hits 100, latency explodes, legit users get 503s. *"This is the problem statement."*
3. **Stop attacks → Reset stats → click SentinelGate**, launch **Botnet** again → attackers get grouped into one campaign and blocked within seconds; legit users unaffected.
4. Launch **Stealth low&slow** → the hardest case; look at the "Why" column.
5. Open **Incident report**.

## Results (`python benchmark.py`, 38–40 s attack windows incl. detection warm-up; 40 simulated humans)
| Attack | Defence | Attack traffic reaching server | Legit users served | Legit users blocked | Server 503s |
|---|---|---|---|---|---|
| Single-IP flood | naive | 0% | 100% | 0 | 0 |
| Single-IP flood | **SentinelGate** | 0% | 100% | 0 | 0 |
| Botnet 150 IPs | naive | **100%** | **6.9%** | 0 | 394 |
| Botnet 150 IPs | **SentinelGate** | **13%** | **87.5%** | 0 | 50 |
| Stealth 200 IPs | naive | **100%** | 81.4% | 0 | 52 |
| Stealth 200 IPs | **SentinelGate** | **12.5%** | **100%** | 0 | 0 |
| Credential stuffing | naive | **100%** | 100% | 0 | 0 |
| Credential stuffing | **SentinelGate** | **11%** | 100% | 0 | 0 |

Honest reading: a plain limiter *does* stop the dumb single-IP flood (we show that fairly). It fails against every distributed attack. The residual 11–13% is the first seconds, before the behaviour window fills; after that attack traffic reaching the server is ~0%.
Run `python -m unittest discover tests -v` for unit tests.

## Project layout
```
common/miniweb.py       dependency-free async HTTP server/client (+ SSE)
target_app/server.py    victim API with finite capacity (503 when overloaded)
gateway/engine.py       budgets, risk scoring, campaign clustering, decisions
gateway/detector.py     IsolationForest + DBSCAN        gateway/features.py  behavioural features
gateway/fingerprint.py  header-order/UA spoof check     gateway/pow.py       stateless proof-of-work
gateway/main.py         proxy pipeline, admin API, live stream, report
gateway/static/dashboard.html   live console           attack/simulator.py  humans + 4 attack styles
benchmark.py            naive vs SentinelGate           tests/test_core.py   unit tests
```

## Limitations & production path (say these to judges — it builds trust)
* The local demo identifies simulated clients from `X-Forwarded-For`. In production, keep `SG_TRUST_XFF=0` unless the gateway is reachable only through a trusted load balancer that overwrites this header; never trust arbitrary client-supplied forwarding headers. Add API-key / JA3-JA4 TLS fingerprints (the header-order check is the same idea, weaker).
* State is in-memory. Production: Redis for budgets/windows, sharded across gateway nodes. Add authentication/authorization for operational controls and deploy behind a hardened reverse proxy with TLS.
* Shared NATs/corporate proxies: behaviour is scored per client, and challenges (not blocks) come first, so a false positive costs ~50 ms.
* Roadmap: poison-resistant online retraining, per-API-key budgets, Envoy/NGINX plugin, WAF deny-list export.
* `X-Sim-Role` is a ground-truth label used only to score the demo; the detector never reads it.

## Optional alerts
`export SG_TELEGRAM_TOKEN=... SG_TELEGRAM_CHAT=...` → a message is sent when a new campaign is detected.
