#!/usr/bin/env python3
"""Run a shell command on the dev VM over its serial console.

The VM's serial port is a QEMU unix socket (see dev-vm.sh). This connects,
sends the command wrapped in unique markers, and prints only its output,
exiting with the command's status. With --wait it first waits until the
guest has a shell (boot can take a minute or two under emulation).

    scripts/vm/vmsh.py [--sock PATH] [--wait SECS] [--timeout SECS] 'uci show network'
"""
import argparse
import os
import re
import socket
import sys
import time
import uuid


def connect(path, wait):
    deadline = time.time() + wait
    while True:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(path)
            return s
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(1)


def read_until(s, pattern, timeout):
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        s.settimeout(max(0.1, deadline - time.time()))
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        m = re.search(pattern, buf, re.S)
        if m:
            return m
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", default=os.environ.get("VM_SOCK", "/home/user/vm/serial.sock"))
    ap.add_argument("--wait", type=float, default=0, help="seconds to wait for a shell first")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("cmd")
    a = ap.parse_args()

    s = connect(a.sock, max(a.wait, 5))
    tag = uuid.uuid4().hex[:12]

    # Probe for a live shell: OpenWRT's console asks "Please press Enter to
    # activate this console" until something is typed.
    deadline = time.time() + max(a.wait, 10)
    while True:
        s.sendall(b"\r")
        s.sendall(f"echo RDY{tag}$((1+1))\r".encode())
        if read_until(s, rf"RDY{tag}2".encode(), 3):
            break
        if time.time() > deadline:
            sys.exit("vmsh: no shell on the serial console")

    # stty -echo keeps the command text out of the captured output.
    wrapped = (f"stty -echo; echo B{tag}; ( {a.cmd} ) 2>&1; "
               f"echo E{tag}$?; stty echo\r")
    s.sendall(wrapped.encode())
    m = read_until(s, rf"\nB{tag}\r?\n(.*?)E{tag}(\d+)".encode(), a.timeout)
    if not m:
        sys.exit("vmsh: timed out waiting for the command")
    sys.stdout.write(m.group(1).decode(errors="replace").replace("\r\n", "\n"))
    sys.exit(int(m.group(2)))


if __name__ == "__main__":
    main()
