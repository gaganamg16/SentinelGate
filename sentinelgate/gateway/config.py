"""All tunables in one place."""
import os

TARGET_HOST, TARGET_PORT = "127.0.0.1", int(os.getenv("SG_TARGET_PORT", 9000))
GATEWAY_PORT = int(os.getenv("SG_PORT", 8080))
TRUST_XFF = os.getenv("SG_TRUST_XFF", "0") == "1"   # trust XFF only behind a proxy you control

# --- behavioural window -------------------------------------------------
WINDOW = 45.0          # seconds of history used to profile a client
MIN_EVENTS = 5         # need this many requests before ML judges a client
TICK = 1.0             # detector loop period (s)

# --- cost-based budget (token bucket measured in "cost points", not requests)
BUDGET_CAP = 400.0
BUDGET_REFILL = 8.0    # cost points / second / client

# --- risk -> action thresholds (0..100) ----------------------------------
T_TARPIT, T_CHALLENGE, T_BLOCK = 30, 50, 70
QUARANTINE = 60.0      # seconds a blocked client stays blocked
POW_BITS = 16          # proof-of-work difficulty for suspicious clients
VERIFY_TTL = 300.0

# --- campaign clustering ---------------------------------------------------
DBSCAN_EPS = 2.4
DBSCAN_MIN = 4

# --- baseline "naive" limiter used for comparison ---------------------------
NAIVE_LIMIT = 100      # requests / minute / IP
