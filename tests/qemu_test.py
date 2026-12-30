#!/usr/bin/env python3
"""Automated QEMU end-to-end verification suite for BastionOS v2.1 (Aegis AI).

Tests:
  - Boots straight into Windows-style GUI Desktop (zero password wall)
  - Starts real Bastion Free LLM Bridge on 127.0.0.1:11435 (reachable at 10.0.2.2:11435)
  - Captures real 1024x768 screenshots:
      build/bastion-desktop.ppm  (Desktop + 9 icons + Security Center)
      build/bastion-ai.ppm       (Live Bastion AI chat window + real HTTP POST reply!)
      build/bastion-apps.ppm     (Start Menu + File Explorer)
      build/bastion-cli.ppm      (CLI suite + intact HTTP headers)
  - Runs full kernel/crypto/W^X/heap/audit/vault/FIM/Ring3/LLM/networking test suite
"""
import importlib.util
import os
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class TestHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"Hello-From-Host-HTTP-Server!\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "BastionTestHTTP/1.0")
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "BastionTestHTTP/1.0")
        self.end_headers()

    def log_message(self, format, *args):
        print(f"[HOST-HTTP] {format % args}", flush=True)


def test_ai_bridge_cascade(mod):
    """Verify free tiers are always tried before paid credits, with 429 cooldown fallback."""
    import urllib.error

    saved_env = dict(os.environ)
    saved_post = mod.http_json_post
    calls = []

    def fake_post(url, headers, payload, timeout=25):
        calls.append(url)
        if "generativelanguage.googleapis.com" in url:
            if headers.get("x-goog-api-key") == "FREE_GEM":
                if os.environ.get("_TEST_429_GEM") == "1":
                    raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
                return {"output_text": "from-free-gemini"}
        if "api.groq.com" in url:
            if os.environ.get("_TEST_429_GROQ") == "1":
                raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
            return {"choices": [{"message": {"content": "from-free-groq"}}]}
        if "api.openai.com" in url:
            return {"choices": [{"message": {"content": "from-paid-openai"}}]}
        raise ConnectionRefusedError("ollama offline in CI")

    try:
        mod.http_json_post = fake_post
        os.environ["GEMINI_API_KEY"] = "FREE_GEM"
        os.environ["GROQ_API_KEY"] = "FREE_GROQ"
        os.environ["OPENAI_API_KEY"] = "PAID_OAI"
        os.environ.pop("BASTION_ALLOW_PAID_FALLBACK", None)
        mod._cooldown_until.clear()

        p, t, r = mod.answer("", "hi")
        assert t == "free" and p.startswith("gemini-free:") and r == "from-free-gemini", (p, t, r)

        os.environ["_TEST_429_GEM"] = "1"
        p, t, r = mod.answer("", "hi")
        assert t == "free" and p.startswith("groq-free:") and r == "from-free-groq", (p, t, r)

        os.environ["_TEST_429_GROQ"] = "1"
        # Default must be STRICT FREE-ONLY (never spend paid credits!)
        p, t, r = mod.answer("", "safe?")
        assert t == "offline" and p == "offline-helper", (p, t, r)

        # Only if explicitly opted in does Tier 3 paid fallback run
        os.environ["BASTION_ALLOW_PAID_FALLBACK"] = "1"
        p, t, r = mod.answer("", "hi")
        assert t == "paid-fallback" and p.startswith("openai-paid:") and r == "from-paid-openai", (p, t, r)
        print("[CI-PASS] Free-only default LLM cascade (free Gemini -> free Groq -> offline helper; paid OFF by default)", flush=True)
    finally:
        mod.http_json_post = saved_post
        mod._cooldown_until.clear()
        os.environ.clear()
        os.environ.update(saved_env)


def start_ai_bridge():
    bridge_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tools", "bastion_ai_bridge.py")
    spec = importlib.util.spec_from_file_location("bastion_ai_bridge", bridge_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    test_ai_bridge_cascade(mod)
    srv = HTTPServer(("127.0.0.1", 11435), mod.BridgeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", s)


def screendump(mon_sock: str, out_path: str):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(mon_sock)
        s.sendall(f"screendump {out_path}\n".encode("ascii"))
        time.sleep(0.8)
        s.close()
        if os.path.exists(out_path):
            print(f"[CI-PASS] Captured screenshot: {out_path}", flush=True)
            return True
    except Exception as exc:
        print(f"[CI-WARN] Screenshot {out_path} skipped: {exc}", flush=True)
    return False


def main():
    iso = sys.argv[1] if len(sys.argv) > 1 else "build/bastionos-x86_64.iso"
    if not os.path.exists(iso):
        print(f"ERROR: ISO not found: {iso}", file=sys.stderr)
        return 1

    httpd = HTTPServer(("127.0.0.1", 8080), TestHTTPHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    ai_srv = start_ai_bridge()

    mon_sock = "/tmp/bastion_qmon.sock"
    if os.path.exists(mon_sock):
        os.unlink(mon_sock)

    cmd = [
        "qemu-system-x86_64",
        "-cdrom", iso,
        "-m", "256M",
        "-cpu", "qemu64,+smep,+smap,+rdrand",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-display", "none",
        "-vga", "std",
        "-serial", "stdio",
        "-d", "cpu_reset,guest_errors",
        "-D", "build/qemu_debug.log",
        "-monitor", f"unix:{mon_sock},server,nowait",
        "-no-reboot",
    ]

    print("[TEST] Launching QEMU:", " ".join(cmd), flush=True)
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
    )

    out_buf = bytearray()
    lock = threading.Lock()

    def reader():
        while True:
            ch = proc.stdout.read(1)
            if not ch:
                break
            with lock:
                out_buf.extend(ch)
            sys.stdout.buffer.write(ch)
            sys.stdout.buffer.flush()

    threading.Thread(target=reader, daemon=True).start()

    def wait_for(pattern: str, timeout: float = 35.0) -> str:
        t0 = time.time()
        while time.time() - t0 < timeout:
            with lock:
                text = strip_ansi(out_buf.decode("utf-8", errors="replace"))
            if pattern in text:
                return text
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (rc={proc.returncode}) waiting for {pattern!r}")
            time.sleep(0.1)
        raise TimeoutError(f"Timed out waiting for {pattern!r}")

    def send(line: str):
        proc.stdin.write((line + "\n").encode("ascii"))
        proc.stdin.flush()

    def mark_offset() -> int:
        with lock:
            return len(out_buf)

    def wait_since(offset: int, pattern: str, timeout: float = 25.0) -> str:
        t0 = time.time()
        while time.time() - t0 < timeout:
            with lock:
                chunk = strip_ansi(out_buf[offset:].decode("utf-8", errors="replace"))
            if pattern in chunk:
                return chunk
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (rc={proc.returncode}) waiting for {pattern!r}")
            time.sleep(0.1)
        raise TimeoutError(f"Timed out waiting for {pattern!r}")

    failures = []
    def check(name: str, ok: bool, detail: str = ""):
        print(f"\n[CI-{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)
        if not ok:
            failures.append(f"{name}: {detail}")

    try:
        # 1. Boot straight into Windows-style Desktop
        wait_for("[GUI] BastionOS Desktop v2.1 ready", timeout=40.0)
        check("Boot straight into Windows-style GUI Desktop", True)
        time.sleep(0.6)
        check("Capture GUI desktop screenshot", screendump(mon_sock, "build/bastion-desktop.ppm"))

        # 2. Live Free LLM API chat in Bastion AI window
        off = mark_offset()
        send("gui:ai Am I safe right now?")
        wait_since(off, "[GUI] ai replied", 20)
        time.sleep(0.6)
        check("Capture Bastion AI live chat screenshot", screendump(mon_sock, "build/bastion-ai.ppm"))

        # 3. File Explorer + Start Menu screenshot
        off = mark_offset()
        send("gui:open files")
        wait_since(off, "[GUI] opened files", 10)
        off = mark_offset()
        send("gui:start")
        wait_since(off, "[GUI] start toggled", 10)
        time.sleep(0.6)
        check("Capture Start Menu + File Explorer screenshot", screendump(mon_sock, "build/bastion-apps.ppm"))

        # 4. Switch cleanly to BastionSH CLI
        off = mark_offset()
        send("gui:cli")
        wait_since(off, "secops@bastion:", 15)
        check("Switch cleanly from Desktop GUI to BastionSH CLI", True)

        # 5. Full kernel self-test suite (incl. LLM JSON tests)
        off = mark_offset()
        send("selftest")
        txt = wait_since(off, "secops@bastion:", 30)
        check("Kernel selftest suite (crypto/W^X/heap/audit/vault/FIM/LLM/Ring3)",
              "SELFTEST RESULT: ALL PASSED" in txt)

        # 6. CLI Free LLM API end-to-end test over custom TCP/IP HTTP POST
        off = mark_offset()
        send("ai explain")
        txt = wait_since(off, "secops@bastion:", 20)
        check("Bastion AI CLI HTTP POST + JSON reply",
              "Bastion AI:" in txt and "BastionOS" in txt)

        # 7. Hardening score
        off = mark_offset()
        send("hardening")
        txt = wait_since(off, "secops@bastion:", 15)
        m = re.search(r"Hardening Score:\s*(\d+)\s*/\s*100", txt)
        score = int(m.group(1)) if m else 0
        check("Kernel hardening score >= 80", score >= 80, f"(score={score}/100)")

        # 8. VFS permission denial
        off = mark_offset()
        send("cat /root/classified.txt")
        txt = wait_since(off, "secops@bastion:", 10)
        check("VFS blocks secops from reading /root/classified.txt", "Permission denied" in txt)

        # 9. Intel e1000, ICMP ping, pcap, TCP scan, HTTP GET
        off = mark_offset()
        send("ifconfig")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Intel e1000 NIC online", "10.0.2.15" in txt and "UP,RUNNING" in txt)

        off = mark_offset()
        send("sniff start; ping 10.0.2.2 2; sniff stop; pcap /tmp/cap.pcap")
        txt = wait_since(off, "secops@bastion:", 20)
        check("ICMP ping to 10.0.2.2 + libpcap export",
              ("2/2 received" in txt or "1/2 received" in txt) and "libpcap v2.4" in txt)

        off = mark_offset()
        send("scan 10.0.2.2 8079-8081")
        txt = wait_since(off, "secops@bastion:", 25)
        check("TCP port scanner finds 10.0.2.2:8080", "8080/tcp  OPEN" in txt)

        off = mark_offset()
        send("httpget 10.0.2.2 8080 /")
        txt = wait_since(off, "secops@bastion:", 20)
        check("HTTP/1.0 GET over custom TCP/IP stack",
              "HTTP/1.0 200 OK" in txt and "Hello-From-Host-HTTP-Server!" in txt)

        # 10. Firewall, IDS, Crypto, Hash Auditor, Vault, Audit Chain
        off = mark_offset()
        send("fw block tcp 9999 out; fw status; ids status")
        txt = wait_since(off, "secops@bastion:", 15)
        check("Firewall rule add & BastionIDS active",
              "Added rule #" in txt and "BastionIDS: ACTIVE" in txt)

        off = mark_offset()
        send("sha256 abc")
        txt = wait_since(off, "secops@bastion:", 10)
        check("SHA-256 CLI", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in txt)

        off = mark_offset()
        send("hashaudit 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Dictionary hash auditor", "MATCH FOUND" in txt and "'password'" in txt)

        off = mark_offset()
        send("vault seal /tmp/s.vlt MyKey99 TopSecretBastion; vault open /tmp/s.vlt MyKey99")
        txt = wait_since(off, "secops@bastion:", 15)
        check("ChaCha20-Poly1305 Vault CLI", "SECRET: TopSecretBastion" in txt)

        off = mark_offset()
        send("audit verify")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Tamper-evident audit chain VALID", "VALID" in txt)
        time.sleep(0.4)
        screendump(mon_sock, "build/bastion-cli.ppm")

        off = mark_offset()
        send("audit tampertest")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Tamper-evident audit chain detects 1-bit modification", "TAMPER DETECTED!" in txt)

        send("poweroff")
        proc.wait(timeout=10)
        check("Clean ACPI poweroff", proc.returncode == 0, f"(rc={proc.returncode})")

    finally:
        httpd.shutdown()
        ai_srv.shutdown()
        if proc.poll() is None:
            proc.kill()

    if failures:
        print("\n=== FAILURES ===", file=sys.stderr)
        for f in failures:
            print(" -", f, file=sys.stderr)
        return 1

    print("\n=== ALL BASTIONOS v2.1 AI + GUI + SECURITY TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
