#!/usr/bin/env python3
"""Browser <-> sftd DTLS handshake test with headless Chrome.

Starts one sftd and a small local web server, then opens a page in headless
Chrome (test/browser/page.html + page.js) that joins a call on the sftd like
a client would:

  1. POST CONFCONN to /sft/<convid>; the reply is the SFT's SETUP (SDP offer)
  2. answer it in an RTCPeerConnection, POST the SETUP response
  3. wait for the connection, report the transport stats

The web server proxies /sft/ to the sftd, so the page needs no CORS. No
media is sent; this only checks ICE + DTLS (+ SRTP keying), and reports
what was negotiated:

  - browser side: RTCTransportStats (tlsVersion, dtlsCipher, srtpCipher...)
  - sftd side: the "reflow(...): DTLS version=... group=..." log line
    (older sftd builds don't print it)

Usage:
  python3 test/browser/run.py --sftd ./sftd-bssl [--pqc] [--workdir DIR]

--pqc starts Chrome with --force-fieldtrials=WebRTC-EnableDtlsPqc/Enabled/.
Chrome comes from --chrome or $CHROME_BIN (default: the macOS app path).
See test/README.md for how to read the output.

Exit code: 0 = connected, 1 = failed, 2 = setup error.
"""

import argparse
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LOCALHOST = "127.0.0.1"
# The page the browser loads: URL path -> (file next to this script, type)
PAGE_FILES = {"/": ("page.html", "text/html"),
              "/page.js": ("page.js", "text/javascript")}
DEFAULT_CHROME = ("/Applications/Google Chrome.app/Contents/MacOS/"
                  "Google Chrome")



class SetupError(Exception):
    pass


def free_port():
    with socket.socket() as s:
        s.bind((LOCALHOST, 0))
        return s.getsockname()[1]


def wait_tcp(port, proc, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise SetupError("sftd exited (%s)" % proc.returncode)
        try:
            with socket.create_connection((LOCALHOST, port), 0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise SetupError("sftd not listening on %d" % port)


def make_handler(sft_port, results):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def do_GET(self):
            page = PAGE_FILES.get(self.path)
            if not page:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            name, ctype = page
            with open(os.path.join(HERE, name), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/result":
                results.append(json.loads(data))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            req = urllib.request.Request(
                "http://%s:%d%s" % (LOCALHOST, sft_port, self.path),
                data=data, method="POST",
                headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    code, out = r.status, r.read()
            except urllib.error.HTTPError as e:
                code, out = e.code, e.read()
            except OSError as e:
                code, out = 502, str(e).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
    return Handler


def run(args):
    workdir = args.workdir or tempfile.mkdtemp(prefix="sft-browser-")
    os.makedirs(workdir, exist_ok=True)
    print("logs: %s" % workdir)

    sft_port = free_port()
    sft_log = open(os.path.join(workdir, "sftd.log"), "w")
    sftd = subprocess.Popen(
        [args.sftd, "-I", LOCALHOST, "-p", str(sft_port),
         "-M", LOCALHOST, "-r", str(free_port()), "-A", LOCALHOST],
        stdout=sft_log, stderr=subprocess.STDOUT)
    chrome = None
    httpd = None
    results = []
    try:
        wait_tcp(sft_port, sftd)

        httpd = http.server.ThreadingHTTPServer(
            (LOCALHOST, 0), make_handler(sft_port, results))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url = "http://%s:%d/" % (LOCALHOST, httpd.server_port)

        argv = [args.chrome, "--headless=new", "--no-first-run",
                "--no-default-browser-check",
                "--user-data-dir=" + os.path.join(workdir, "chrome-profile"),
                # Plain host candidates; sftd can't resolve mDNS names
                "--disable-features=WebRtcHideLocalIpsWithMdns",
                "--enable-logging=stderr", "--v=0"]
        if args.pqc:
            argv.append("--force-fieldtrials=WebRTC-EnableDtlsPqc/Enabled/")
        argv.append(url)
        chrome_log = open(os.path.join(workdir, "chrome.log"), "w")
        chrome = subprocess.Popen(argv, stdout=chrome_log,
                                  stderr=subprocess.STDOUT)

        end = time.time() + args.timeout
        while not results and time.time() < end:
            if chrome.poll() is not None:
                raise SetupError("chrome exited (%s), see chrome.log"
                                 % chrome.returncode)
            time.sleep(0.2)
        time.sleep(1)  # let sftd log the handshake
    finally:
        if chrome:
            chrome.terminate()
            try:
                chrome.wait(5)
            except subprocess.TimeoutExpired:
                chrome.kill()
        if httpd:
            httpd.shutdown()
        sftd.terminate()
        try:
            sftd.wait(5)
        except subprocess.TimeoutExpired:
            sftd.kill()
        sft_log.close()

    with open(os.path.join(workdir, "sftd.log"), errors="replace") as f:
        slog = f.read()
    dtlsv = re.findall(r"reflow\([^)]*\): DTLS version=(.*)", slog)
    estab = re.findall(r"DTLS established \((suite=[^)]*)\)", slog)

    if not results:
        print("FAIL: no result from the page within %ds" % args.timeout)
        return 1
    res = results[0]
    with open(os.path.join(workdir, "result.json"), "w") as f:
        json.dump(res, f, indent=2)

    t = res.get("transport") or {}
    print("chrome:   %s" % res.get("userAgent"))
    print("trial:    %s" % ("WebRTC-EnableDtlsPqc/Enabled/" if args.pqc
                            else "none"))
    if res.get("error"):
        print("error:    %s" % res["error"])
    print("state:    %s" % res.get("connectionState"))
    for k in ("dtlsState", "tlsVersion", "dtlsCipher", "srtpCipher",
              "dtlsRole"):
        print("%-9s %s" % (k + ":", t.get(k)))
    extra = {k: v for k, v in t.items()
             if re.search(r"group|kem|curve|key", k, re.I)}
    if extra:
        print("other:    %s" % extra)
    print("sftd:     %s" % ("; ".join("version=" + s for s in dtlsv)
                            if dtlsv else "(no DTLS version line)"))
    if estab:
        print("sftd:     DTLS established %s" % estab[0])

    ok = res.get("connectionState") == "connected"
    print("\nRESULT: %s  (logs in %s)" % ("PASS" if ok else "FAIL", workdir))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(
        description="headless Chrome <-> sftd DTLS handshake test")
    ap.add_argument("--sftd", required=True)
    ap.add_argument("--chrome", default=os.environ.get("CHROME_BIN",
                                                       DEFAULT_CHROME))
    ap.add_argument("--pqc", action="store_true",
                    help="Chrome field trial WebRTC-EnableDtlsPqc/Enabled/")
    ap.add_argument("--timeout", type=int, default=40)
    ap.add_argument("--workdir", help="log dir (default: new temp dir)")
    args = ap.parse_args()
    try:
        return run(args)
    except SetupError as e:
        print("SETUP ERROR: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
