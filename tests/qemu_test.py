#!/usr/bin/env python3
"""Automated QEMU end-to-end verification suite for BastionOS.

Tests:
  - Higher-half Multiboot2 boot & framebuffer console
  - Password authentication (wrong password rejection + valid login)
  - Full kernel self-test suite (NIST/FIPS/RFC crypto, W^X, hardened heap,
    audit hash chain, ChaCha20-Poly1305 vault, FIM, Ring 3 ELF64 execution,
    irreversible capability drop, Ring 3 #GP fault containment)
  - Hardening score audit
  - VFS POSIX permission enforcement
  - Real Intel e1000 networking (ARP, ICMP ping, TCP port scan, HTTP/1.0 GET)
  - Live packet capture + libpcap v2.4 export
  - Firewall rule injection & BastionIDS inspection
  - SHA-256 CLI & dictionary hash auditor
  - Vault seal/open & tamper-evident audit chain verification + tamper detection
  - Graphical framebuffer screenshot capture (build/bastion-screenshot.png)
  - Clean ACPI poweroff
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


def main():
    iso = sys.argv[1] if len(sys.argv) > 1 else "build/bastionos-x86_64.iso"
    if not os.path.exists(iso):
        print(f"ERROR: ISO not found: {iso}", file=sys.stderr)
        return 1

    # Start local HTTP server reachable from QEMU SLiRP guest at 10.0.2.2:8080
    httpd = HTTPServer(("127.0.0.1", 8080), TestHTTPHandler)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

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
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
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

    rt = threading.Thread(target=reader, daemon=True)
    rt.start()

    def wait_for(pattern: str, timeout: float = 25.0) -> str:
        t0 = time.time()
        while time.time() - t0 < timeout:
            with lock:
                text = strip_ansi(out_buf.decode("utf-8", errors="replace"))
            if pattern in text:
                return text
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited prematurely (rc={proc.returncode}) while waiting for {pattern!r}")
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
                raise RuntimeError(f"QEMU exited prematurely (rc={proc.returncode}) while waiting for {pattern!r}")
            time.sleep(0.1)
        raise TimeoutError(f"Timed out waiting for {pattern!r} in new output")

    failures = []
    def check(name: str, ok: bool, detail: str = ""):
        status = "PASS" if ok else "FAIL"
        print(f"\n[CI-{status}] {name} {detail}", flush=True)
        if not ok:
            failures.append(f"{name}: {detail}")

    try:
        # 1. Boot to login gate
        wait_for("bastion login:", timeout=40.0)
        check("Boot to login prompt", True)

        # 2. Wrong password rejection
        off = mark_offset()
        send("secops")
        wait_since(off, "Password:", 10)
        off = mark_offset()
        send("wrong-password-123")
        txt = wait_since(off, "bastion login:", 15)
        check("Reject invalid password", "Invalid username or password" in txt)

        # 3. Valid PBKDF2 login
        off = mark_offset()
        send("secops")
        wait_since(off, "Password:", 10)
        off = mark_offset()
        send("bastion")
        txt = wait_since(off, "secops@bastion:", 15)
        check("PBKDF2 login as secops", "Welcome, secops!" in txt)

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

        # 9. Real TCP 3-way handshake + HTTP/1.0 GET
        off = mark_offset()
        send("httpget 10.0.2.2 8080 /")
        txt = wait_since(off, "secops@bastion:", 20)
        check("HTTP/1.0 GET over custom TCP/IP stack", "Hello-From-Host-HTTP-Server!" in txt)

        # 10. Firewall & IDS checks
        off = mark_offset()
        send("fw block tcp 9999 out; fw status; ids status")
        txt = wait_since(off, "secops@bastion:", 15)
        check("Firewall rule add & BastionIDS active",
              "Added rule #" in txt and "BastionIDS: ACTIVE" in txt)

        # 11. Crypto CLI & dictionary hash auditor & Vault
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

        # 12. Audit hash chain verification
        off = mark_offset()
        send("audit verify")
        txt = wait_since(off, "secops@bastion:", 10)
        check("Tamper-evident audit chain VALID", "VALID" in txt)

        # Capture real graphical framebuffer screenshot via QEMU monitor!
        time.sleep(0.5)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(mon_sock)
            s.sendall(b"screendump build/bastion-screenshot.ppm\n")
            time.sleep(1.0)
            s.close()
            if os.path.exists("build/bastion-screenshot.ppm"):
                print("[CI-PASS] Captured QEMU framebuffer screenshot: build/bastion-screenshot.ppm", flush=True)
        except Exception as exc:
            print(f"[CI-WARN] Screenshot skipped: {exc}", flush=True)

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

    if failures or not os.path.exists("build/bastion-screenshot.ppm"):
        if os.path.exists("build/qemu_debug.log"):
            print("\n=== QEMU DEBUG LOG (tail 120 lines) ===", file=sys.stderr)
            with open("build/qemu_debug.log", "r", errors="replace") as lf:
                lines = lf.readlines()
            for ln in lines[-120:]:
                sys.stderr.write(ln)

    if failures:
        print("\n=== FAILURES ===", file=sys.stderr)
        for f in failures:
            print(" -", f, file=sys.stderr)
        return 1

    print("\n=== ALL BASTIONOS END-TO-END QEMU TESTS PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
