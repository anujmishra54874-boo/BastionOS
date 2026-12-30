#!/usr/bin/env python3
"""BastionOS Free LLM API Bridge (zero external dependencies).

Runs on your host PC (127.0.0.1:11435) alongside QEMU so BastionOS can talk
to free cloud HTTPS LLMs WITHOUT storing any API key inside the OS image or repo!

Supported free providers (auto-selected in priority order):
  1. Google Gemini Free API  (env: GEMINI_API_KEY, uses Interactions API)
  2. Groq Free Tier          (env: GROQ_API_KEY)
  3. OpenRouter :free models (env: OPENROUTER_API_KEY)
  4. Ollama Local (100% free offline, auto-detected at http://127.0.0.1:11434)
  5. Built-in Offline Helper (when no key / Ollama is running yet)

Security:
  - Binds strictly to loopback (127.0.0.1) — never exposed to LAN or internet.
  - Enforces strict JSON size cap (8 KiB).
  - Never logs or returns API keys.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BODY = 8192
HOST = "127.0.0.1"
PORT = int(os.environ.get("BASTION_AI_PORT", "11435"))


def http_json_post(url: str, headers: dict, payload: dict, timeout: int = 25) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def ask_gemini(system: str, prompt: str, key: str) -> tuple[str, str]:
    model = os.environ.get("BASTION_AI_MODEL", "gemini-3.6-flash")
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


def answer(system: str, prompt: str) -> tuple[str, str]:
    gem = os.environ.get("GEMINI_API_KEY", "").strip()
    if gem:
        return ask_gemini(system, prompt, gem)

    groq = os.environ.get("GROQ_API_KEY", "").strip()
    if groq:
        model = os.environ.get("BASTION_AI_MODEL", "llama-3.3-70b-versatile")
        return ask_openai_compat("https://api.groq.com/openai/v1/chat/completions", model, groq, system, prompt)

    orr = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if orr:
        model = os.environ.get("BASTION_AI_MODEL", "meta-llama/llama-3.3-70b-instruct:free")
        return ask_openai_compat(
            "https://openrouter.ai/api/v1/chat/completions",
            model,
            orr,
            system,
            prompt,
            extra={"HTTP-Referer": "https://github.com/anujmishra54874-boo/BastionOS", "X-Title": "BastionOS"},
        )

    ol = ask_ollama(system, prompt)
    if ol:
        return ol

    # Safe offline helper when no free cloud key or Ollama server is configured yet
    p = prompt.lower()
    if "safe" in p or "status" in p or "security" in p:
        return "offline-helper", (
            "BastionOS protection is active (W^X, SMEP/SMAP, Firewall, BastionIDS, SHA-256 audit log). "
            "Set GEMINI_API_KEY, GROQ_API_KEY, or OPENROUTER_API_KEY (free tier) or run Ollama for full AI replies."
        )
    if "firewall" in p:
        return "offline-helper", "Your firewall blocks risky inbound ports (23, 135-139, 445, 3389). Toggle it in Security Center."
    if "password" in p:
        return "offline-helper", "Use 14+ chars mixing letters, numbers & symbols. Check any password inside the Vault app!"
    if "ids" in p:
        return "offline-helper", "BastionIDS watches packets for SYN/XMAS/NULL scans, ARP spoofing, floods, SQLi/XSS & NOP sleds."
    return "offline-helper", (
        "Bridge running! For full free LLM replies, set GEMINI_API_KEY, GROQ_API_KEY, "
        "OPENROUTER_API_KEY, or run Ollama locally and restart this bridge."
    )


class BridgeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "BastionOS AI Bridge"})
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
            provider, reply = answer(system, prompt)
            self._send_json(200, {"provider": provider, "reply": reply[:600]})
        except urllib.error.HTTPError as exc:
            self._send_json(502, {"error": f"upstream HTTP {exc.code}"})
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
    print(f"[Bastion AI Bridge] Listening strictly on http://{HOST}:{PORT}/ask", flush=True)
    if os.environ.get("GEMINI_API_KEY"):
        print("[Bastion AI Bridge] Provider: Google Gemini Free API", flush=True)
    elif os.environ.get("GROQ_API_KEY"):
        print("[Bastion AI Bridge] Provider: Groq Free Tier", flush=True)
    elif os.environ.get("OPENROUTER_API_KEY"):
        print("[Bastion AI Bridge] Provider: OpenRouter :free", flush=True)
    else:
        print("[Bastion AI Bridge] No cloud key set — will use local Ollama or built-in offline helper.", flush=True)
    HTTPServer((HOST, PORT), BridgeHandler).serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
