"""Alerting: console always; Telegram if SG_TELEGRAM_TOKEN and SG_TELEGRAM_CHAT are set."""
import json
import os
import threading
import urllib.request


def _send(token, chat, text):
    try:
        data = json.dumps({"chat_id": chat, "text": text}).encode()
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data,
                                     {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:
        print("[alert] telegram failed:", e, flush=True)


def notify(text: str):
    print("[ALERT]", text, flush=True)
    tok, chat = os.getenv("SG_TELEGRAM_TOKEN"), os.getenv("SG_TELEGRAM_CHAT")
    if tok and chat:
        threading.Thread(target=_send, args=(tok, chat, "SentinelGate: " + text), daemon=True).start()
