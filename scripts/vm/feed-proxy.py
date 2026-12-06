#!/usr/bin/env python3
"""Caching HTTP front for downloads.openwrt.org, for the dev VM.

The VM's apk can't reach the internet directly from a sandboxed host, so
dev-vm.sh points its feeds at http://10.0.2.2:<port>/ (QEMU user-net's
alias for the host) and this fetches upstream over HTTPS (honouring the
host's HTTPS_PROXY / SSL_CERT_FILE) and caches to disk. Integrity is still
apk's job: indexes and packages are signature-checked against
/etc/apk/keys inside the VM, so a cache or plain-HTTP hop can't slip in a
modified package.

    scripts/vm/feed-proxy.py [--port 8099] [--cache ~/vm/feed-cache]
"""
import argparse
import http.server
import os
import pathlib
import shutil
import urllib.error
import urllib.request

UPSTREAM = "https://downloads.openwrt.org"


class Handler(http.server.BaseHTTPRequestHandler):
    cache: pathlib.Path

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self.send_response(204)
            self.end_headers()
            return
        # Files only: a directory URL cached as a file would shadow the
        # directory of the same name and break every later fetch under it.
        if ".." in path or not path.startswith("/releases/") or path.endswith("/"):
            self.send_error(404)
            return
        local = self.cache / path.lstrip("/")
        # Indexes change between point releases' rebuilds; always refetch
        # them. Packages are immutable by name, so serve those from cache.
        is_index = path.endswith(".adb") and "/packages.adb" in path
        if not local.exists() or is_index:
            try:
                with urllib.request.urlopen(UPSTREAM + path, timeout=120) as r:
                    local.parent.mkdir(parents=True, exist_ok=True)
                    tmp = local.with_suffix(local.suffix + ".part")
                    with open(tmp, "wb") as f:
                        shutil.copyfileobj(r, f)
                    os.replace(tmp, local)
            except urllib.error.HTTPError as e:
                self.send_error(e.code)
                return
            except OSError as e:
                self.send_error(502, str(e))
                return
        data = local.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print("feed-proxy:", fmt % args, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--cache", default=os.path.expanduser("~/vm/feed-cache"))
    a = ap.parse_args()
    Handler.cache = pathlib.Path(a.cache)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"feed-proxy: http://127.0.0.1:{a.port}/ -> {UPSTREAM} (cache {a.cache})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
