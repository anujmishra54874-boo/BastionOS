#!/usr/bin/env python3
"""BastionOS Free-First LLM API Bridge (zero external dependencies).

Runs on your host PC (127.0.0.1:11435) alongside QEMU so BastionOS can talk
to free and optional paid-fallback HTTPS LLMs WITHOUT storing any API key inside
the OS image or public GitHub repository!

Free-first priority cascade (automatically skips on HTTP 429 / error with cooldown):
  Tier 1 (FREE cloud tiers - always preferred):
    0. FreeLLMAPI Gateway      (env: FREELLMAPI_API_KEY, optional FREELLMAPI_URL)
    1. Google Gemini Free API  (env: GEMINI_API_KEY, Interactions API)
    2. Groq Free Tier          (env: GROQ_API_KEY)
    3. OpenRouter :free models (env: OPENROUTER_API_KEY)
  Tier 2 (FREE local offline):
    4. Ollama Local            (auto-detected at http://127.0.0.1:11434)
  Tier 3 (OPT-IN credit fallback - OFF by default so credits are NEVER used!):
    5. Gemini Paid/Credit Key  (env: GEMINI_PAID_API_KEY)
    6. OpenAI API Key          (env: OPENAI_API_KEY, default gpt-4o-mini)
    7. OpenRouter Paid Key     (env: OPENROUTER_PAID_KEY)
       (Disabled by default. Only enabled if you set BASTION_ALLOW_PAID_FALLBACK=1.)
  Tier 4 (Always available):
    8. Built-in Offline Security Helper

Security:
  - Binds strictly to loopback (127.0.0.1) - never exposed to LAN or internet.
  - Enforces strict JSON size cap (8 KiB).
  - Never logs or returns API keys.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BODY = 8192
HOST = "127.0.0.1"
PORT = int(os.environ.get("BASTION_AI_PORT", "11435"))
COOLDOWN_SEC = int(os.environ.get("BASTION_COOLDOWN_SEC", "60"))
_cooldown_until: dict[str, float] = {}


def _is_cooling(name: str) -> bool:
    return time.monotonic() < _cooldown_until.get(name, 0.0)


def _mark_cooldown(name: str, seconds: int = COOLDOWN_SEC) -> None:
    _cooldown_until[name] = time.monotonic() + max(1, seconds)


def http_json_post(url: str, headers: dict, payload: dict, timeout: int = 25) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def ask_gemini(system: str, prompt: str, key: str, model_env: str = "BASTION_GEMINI_MODEL") -> tuple[str, str]:
    model = os.environ.get(model_env, os.environ.get("BASTION_AI_MODEL", "gemini-3.6-flash"))
    combined = f"{system}\n\nUser: {prompt}" if system else prompt
    res = http_json_post(
        "https://generativelanguage.googleapis.com/v1beta/interactions",
        {
            "Content-Type": "application/json",
            "x-goog-api-key": key,
            "Api-Revision": "2026-05-20",
        },
        {"model": model, "input": combined},
    )
    if isinstance(res.get("output_text"), str) and res["output_text"].strip():
        return model, res["output_text"].strip()
    for step in res.get("steps", []):
        if step.get("type") == "model_output":
            for blk in step.get("content", []):
                if blk.get("type") == "text" and blk.get("text"):
                    return model, blk["text"].strip()
    return model, json.dumps(res)[:400]


def ask_openai_compat(url: str, model: str, key: str, system: str, prompt: str, extra=None) -> tuple[str, str]:
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    if extra:
        headers.update(extra)
    msgs = []
    if system:
        msgs.append({"role": "system", "content": system})
    msgs.append({"role": "user", "content": prompt})
    res = http_json_post(url, headers, {"model": model, "messages": msgs, "temperature": 0.4})
    choices = res.get("choices") or []
    if choices and isinstance(choices[0], dict):
        content = (choices[0].get("message") or {}).get("content", "")
        if content:
            return model, content.strip()
    return model, "Empty reply from provider."


def ask_ollama(system: str, prompt: str) -> tuple[str, str] | None:
    model = os.environ.get("OLLAMA_MODEL", "llama3.2")
    try:
        res = http_json_post(
            "http://127.0.0.1:11434/api/generate",
            {"Content-Type": "application/json"},
            {"model": model, "system": system, "prompt": prompt, "stream": False},
            timeout=20,
        )
        txt = res.get("response", "").strip()
        if txt:
            return f"ollama/{model}", txt
    except Exception:
        return None
    return None


def _build_candidates() -> list[tuple[str, str, Callable]]:
    """Build ordered list of (name, tier, fn) with ALL free tiers strictly first."""
    cands: list[tuple[str, str, Callable]] = []

    # Tier 1: FREE cloud APIs
    flm_key = os.environ.get("FREELLMAPI_API_KEY", "").strip()
    if flm_key:
        flm_base = os.environ.get("FREELLMAPI_URL", "https://freellmapi-889981044895.asia-south1.run.app").strip().rstrip("/") or "https://freellmapi-889981044895.asia-south1.run.app"
        flm_chat = f"{flm_base}/chat/completions" if flm_base.endswith("/v1") else f"{flm_base}/v1/chat/completions"
        flm_model = os.environ.get("FREELLMAPI_MODEL", "auto").strip() or "auto"
        cands.append(("freellmapi", "free", lambda s, p, u=flm_chat, k=flm_key, m=flm_model: ask_openai_compat(u, m, k, s, p)))

    gem = os.environ.get("GEMINI_API_KEY", "").strip()
    if gem:
        cands.append(("gemini-free", "free", lambda s, p, k=gem: ask_gemini(s, p, k)))

    groq = os.environ.get("GROQ_API_KEY", "").strip()
    if groq:
        gm = os.environ.get("BASTION_GROQ_MODEL", "llama-3.3-70b-versatile")
        cands.append(("groq-free", "free", lambda s, p, k=groq, m=gm: ask_openai_compat(
            "https://api.groq.com/openai/v1/chat/completions", m, k, s, p)))

    orr = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if orr:
        om = os.environ.get("BASTION_OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")
        cands.append(("openrouter-free", "free", lambda s, p, k=orr, m=om: ask_openai_compat(
            "https://openrouter.ai/api/v1/chat/completions", m, k, s, p,
            extra={"HTTP-Referer": "https://github.com/anujmishra54874-boo/BastionOS", "X-Title": "BastionOS"})))

    # Tier 2: FREE local Ollama
    cands.append(("ollama-local", "free-local", lambda s, p: ask_ollama(s, p)))

    # Tier 3: PAID / CREDIT fallback (STRICTLY OFF by default - zero credit spend!)
    allow_paid = os.environ.get("BASTION_ALLOW_PAID_FALLBACK", "0").strip() in ("1", "true", "yes")
    if allow_paid:
        gem_paid = os.environ.get("GEMINI_PAID_API_KEY", "").strip()
        if gem_paid:
            cands.append(("gemini-paid", "paid-fallback", lambda s, p, k=gem_paid: ask_gemini(
                s, p, k, model_env="GEMINI_PAID_MODEL")))

        oai_paid = os.environ.get("OPENAI_API_KEY", "").strip()
        if oai_paid:
            oai_m = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
            cands.append(("openai-paid", "paid-fallback", lambda s, p, k=oai_paid, m=oai_m: ask_openai_compat(
                "https://api.openai.com/v1/chat/completions", m, k, s, p)))

        orr_paid = os.environ.get("OPENROUTER_PAID_KEY", "").strip()
        if orr_paid:
            opm = os.environ.get("OPENROUTER_PAID_MODEL", "openai/gpt-4o-mini")
            cands.append(("openrouter-paid", "paid-fallback", lambda s, p, k=orr_paid, m=opm: ask_openai_compat(
                "https://openrouter.ai/api/v1/chat/completions", m, k, s, p,
                extra={"HTTP-Referer": "https://github.com/anujmishra54874-boo/BastionOS", "X-Title": "BastionOS"})))

    return cands


def answer(system: str, prompt: str) -> tuple[str, str, str]:
    """Return (provider_label, tier, reply). Always exhausts free providers before paid credits."""
    for name, tier, fn in _build_candidates():
        if _is_cooling(name):
            continue
        try:
            res = fn(system, prompt)
            if res is None:
                continue
            model, txt = res
            if txt and txt.strip():
                return f"{name}:{model}", tier, txt.strip()
        except urllib.error.HTTPError as exc:
            # Rate-limited / quota exhausted -> cooldown and cascade to next provider
            _mark_cooldown(name, COOLDOWN_SEC if exc.code == 429 else 15)
            continue
        except Exception:
            _mark_cooldown(name, 10)
            continue

    # Tier 4: Safe offline helper when no free cloud key, Ollama, or paid fallback succeeded
    p = prompt.lower()
    if "safe" in p or "status" in p or "security" in p:
        return "offline-helper", "offline", (
            "BastionOS protection is active (W^X, SMEP/SMAP, Firewall, BastionIDS, SHA-256 audit log). "
            "Set GEMINI_API_KEY, GROQ_API_KEY, or OPENROUTER_API_KEY (free tier) or run Ollama for full AI replies."
        )
    if "firewall" in p:
        return "offline-helper", "offline", "Your firewall blocks risky inbound ports (23, 135-139, 445, 3389). Toggle it in Security Center."
    if "password" in p:
        return "offline-helper", "offline", "Use 14+ chars mixing letters, numbers & symbols. Check any password inside the Vault app!"
    if "ids" in p:
        return "offline-helper", "offline", "BastionIDS watches packets for SYN/XMAS/NULL scans, ARP spoofing, floods, SQLi/XSS & NOP sleds."
    return "offline-helper", "offline", (
        "Bridge running! For full free LLM replies, set GEMINI_API_KEY, GROQ_API_KEY, "
        "OPENROUTER_API_KEY, or run Ollama locally and restart this bridge."
    )


class BridgeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            free_list = [n for n, t, _ in _build_candidates() if t.startswith("free")]
            paid_list = [n for n, t, _ in _build_candidates() if t == "paid-fallback"]
            self._send_json(200, {
                "status": "ok",
                "service": "BastionOS Free-First AI Bridge",
                "free_providers": free_list,
                "paid_fallback": paid_list,
            })
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            self._send_json(400, {"error": "invalid payload length"})
            return
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8", errors="replace"))
        except Exception:
            self._send_json(400, {"error": "invalid JSON"})
            return

        prompt = str(body.get("prompt", "")).strip()
        system = str(body.get("system", "")).strip()
        if not prompt:
            self._send_json(400, {"error": "missing prompt"})
            return

        try:
            provider, tier, reply = answer(system, prompt)
            self._send_json(200, {"provider": provider, "tier": tier, "reply": reply[:600]})
        except Exception as exc:
            self._send_json(502, {"error": str(exc)[:80]})

    def _send_json(self, code: int, obj: dict):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format, *args):
        pass


def main():
    cands = _build_candidates()
    free_names = [n for n, t, _ in cands if t.startswith("free")]
    paid_names = [n for n, t, _ in cands if t == "paid-fallback"]
    print(f"[Bastion AI Bridge] Listening strictly on http://{HOST}:{PORT}/ask", flush=True)
    print(f"[Bastion AI Bridge] Free-first order: {', '.join(free_names)}", flush=True)
    if paid_names:
        print(f"[Bastion AI Bridge] Paid credit fallback (last resort only): {', '.join(paid_names)}", flush=True)
    else:
        print("[Bastion AI Bridge] Paid credit fallback: DISABLED (100% free mode)", flush=True)
    HTTPServer((HOST, PORT), BridgeHandler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
