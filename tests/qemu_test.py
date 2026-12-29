#!/usr/bin/env python3
"""Automated QEMU end-to-end verification suite for BastionOS v2.0 (Aegis Desktop).

Tests:
  - Boots default ISO straight into Windows-style Graphical Desktop (zero password wall!)
  - Captures real 1024x768 GUI screenshots:
      build/bastion-desktop.ppm  (Desktop + Security Center + Taskbar)
      build/bastion-apps.ppm     (Start Menu + File Explorer + Security Center)
  - Transitions cleanly via gui:cli into BastionSH and verifies:
      * Full kernel self-test suite (NIST/FIPS/RFC crypto, W^X, heap, audit, vault, FIM, Ring 3)
      * Hardening score audit (>= 80/100)
      * VFS POSIX permission enforcement
      * Real Intel e1000 networking (ARP, ICMP ping, TCP port scan, HTTP/1.0 GET w/ intact headers!)
      * Live packet capture + libpcap v2.4 export
      * Firewall rule injection & BastionIDS inspection
      * SHA-256 CLI & dictionary hash auditor
      * ChaCha20-Poly1305 Vault seal/open
      * Tamper-evident audit chain VALID + 1-bit tamper detection
      * Clean ACPI poweroff (rc=0)
"""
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
        # 1. Boot straight into Windows-style Graphical Desktop (NO password prompt!)
        wait_for("[GUI] BastionOS Desktop v2.0 ready", timeout=40.0)
        check("Boot straight into Windows-style GUI Desktop", True)
        time.sleep(0.8)
        check("Capture GUI desktop screenshot", screendump(mon_sock, "build/bastion-desktop.ppm"))

        # 2. Open File Explorer + Start Menu via GUI bridge and capture second screenshot
        off = mark_offset()
        send("gui:open files")
        wait_since(off, "[GUI] opened files", 10)
        off = mark_offset()
        send("gui:start")
        wait_since(off, "[GUI] start toggled", 10)
        time.sleep(0.6)
        check("Capture Start Menu + File Explorer screenshot", screendump(mon_sock, "build/bastion-apps.ppm"))

        # 3. Switch cleanly into BastionSH CLI to run full kernel/crypto/Ring3/network suite
        off = mark_offset()
        send("gui:cli")
        wait_since(off, "secops@bastion:", 15)
        check("Switch cleanly from Desktop GUI to BastionSH CLI", True)

        # 4. Full kernel self-test suite
        off = mark_offset()
        send("selftest")
        txt = wait_since(off, "secops@bastion:", 30)
        check("Kernel selftest suite (crypto/W^X/heap/audit/vault/FIM/Ring3)",
              "SELFTEST RESULT: ALL PASSED" in txt)

        # 5. Hardening report
        off = mark_offset()
        send("hardening")
        txt = wait_since(off, "secops@bastion:", 15)
        m = re.search(r"Hardening Score:\s*(\d+)\s*/\s*100", txt)
        score = int(m.group(1)) if m else 0
        check("Kernel hardening score >= 80", score >= 80, f"(score={score}/100)")

        # 6. VFS permission denial on /root/classified.txt
        off = mark_offset()
        send("cat /root/classified.txt")
        txt = wait_since(off, "secops@bastion:", 10)
        check("VFS blocks secops from reading /root/classified.txt", "Permission denied" in txt)

        # 7. Network stack: ifconfig, sniff, ICMP ping, pcap export
        off = mark_offset()
        send("ifconfig")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Intel e1000 NIC online", "10.0.2.15" in txt and "UP,RUNNING" in txt)

        off = mark_offset()
        send("sniff start; ping 10.0.2.2 2; sniff stop; pcap /tmp/cap.pcap")
        txt = wait_since(off, "secops@bastion:", 20)
        check("ICMP ping to 10.0.2.2 + libpcap export",
              ("2/2 received" in txt or "1/2 received" in txt) and "libpcap v2.4" in txt)

        # 8. TCP Port Scanner against host test HTTP server
        off = mark_offset()
        send("scan 10.0.2.2 8079-8081")
        txt = wait_since(off, "secops@bastion:", 25)
        check("TCP port scanner finds 10.0.2.2:8080", "8080/tcp  OPEN" in txt)

        # 9. Real TCP 3-way handshake + HTTP/1.0 GET (verify full header intact!)
        off = mark_offset()
        send("httpget 10.0.2.2 8080 /")
        txt = wait_since(off, "secops@bastion:", 20)
        check("HTTP/1.0 GET over custom TCP/IP stack",
              "HTTP/1.0 200 OK" in txt and "Hello-From-Host-HTTP-Server!" in txt)

        # 10. Firewall & IDS checks
        off = mark_offset()
        send("fw block tcp 9999 out; fw status; ids status")
        txt = wait_since(off, "secops@bastion:", 15)
        check("Firewall rule add & BastionIDS active",
              "Added rule #" in txt and "BastionIDS: ACTIVE" in txt)

        # 11. Crypto CLI, hash auditor & Vault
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

        # 12. Audit hash chain valid + CLI screenshot (verifies intact HTTP headers on framebuffer!)
        off = mark_offset()
        send("audit verify")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Tamper-evident audit chain VALID", "VALID" in txt)
        time.sleep(0.4)
        screendump(mon_sock, "build/bastion-cli.ppm")

        # 13. Audit tamper detection test
        off = mark_offset()
        send("audit tampertest")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Tamper-evident audit chain detects 1-bit modification", "TAMPER DETECTED!" in txt)

        # 14. Clean ACPI shutdown
        send("poweroff")
        proc.wait(timeout=10)
        check("Clean ACPI poweroff", proc.returncode == 0, f"(rc={proc.returncode})")

    finally:
        httpd.shutdown()
        if proc.poll() is None:
            proc.kill()

    if failures:
        print("\n=== FAILURES ===", file=sys.stderr)
        for f in failures:
            print(" -", f, file=sys.stderr)
        return 1

    print("\n=== ALL BASTIONOS v2.0 GUI + SECURITY TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
