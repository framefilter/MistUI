#!/usr/bin/env python3
"""Read-only check of a router's bootloader and its environment.

Copies the `u-boot` and `u-boot-env` partitions off the router (`cat
/dev/mtdN` over SSH; nothing on the router is written) and checks them
here:

  * u-boot: is it byte-for-byte a known published build, and is the rest
    of the partition blank (0xff) — i.e. nothing appended after it?
  * u-boot-env: blank (built-in defaults apply) or a valid environment?
    If valid, show every variable and flag the ones that change what
    boots or who can stop it (bootcmd, bootargs, stop/delay keys...).

    ROUTER=192.168.1.1 scripts/check-bootloader.py      # fetch + check
    scripts/check-bootloader.py --dir DUMPS              # re-check saved dumps

Dumps are saved (default ./bootloader-dumps/<host>-<time>/) so they can be
compared later or against another unit. Reading from a running OS trusts
that OS; for a router you suspect, read the SPI chip with a programmer
instead and point --dir at that.

Exit status: 0 = everything matched, 1 = something to look at, 2 = error.
"""
import argparse
import datetime
import hashlib
import os
import pathlib
import subprocess
import sys
import zlib

# Known published builds: sha256 of the image bytes -> description.
KNOWN_UBOOT = {
    # gl-inet/uboot-source-for_mtk bin/uboot-mt300n-v2.bin, commit 5c609f4
    # (built 2019-03-13; "U-Boot 1.1.3", Ralink SDK 4.3.0.0).
    "d80c9fd3d6c5cb8ff21cefa87aa9f0e7a2b4a0c1d1f356f9daafa2ed53a973a6":
        ("GL.iNet MT300N-V2 published U-Boot (2019-03-13)", 122856),
}

# Builds found on real units that are NOT the published one, so cannot be
# matched to source. Listed so a second unit with the same factory build is
# recognised, but still reported: "seen before" is not "verified".
# sha256 of the image with its padding (0xff or 0x00) stripped.
SEEN_UBOOT = {
    # The dev Mango, read 2026-12-07: "U-Boot 1.1.3 (Apr 26 2018 -
    # 15:30:15)", the 'gl' stop string, web failsafe, `run lu/lf/lc`;
    # padded with zeros, not 0xff.
    "ac025acb3bed87633c7f0510e0f978b9e8dda503dc0de53771d327b80325ce34": "GL.iNet factory U-Boot, Apr 26 2018 (dev Mango)",
}

# The environment GL's build ships with (include/configs/rt2880.h); any
# other value of these is worth a look.
EXPECTED_ENV = {
    "bootcmd": "bootm 0xbc050000",
    "bootdelay": "2",
    "baudrate": "115200",
    "ipaddr": "192.168.1.1",
    "serverip": "192.168.1.2",
}
# Variables that change what boots, how, or who can interrupt it. Their mere
# presence is notable when the stock build doesn't set them.
SENSITIVE = {"bootcmd", "bootargs", "altbootcmd", "preboot", "bootstopkey",
             "bootstopkey2", "bootdelaykey", "bootdelaykey2", "bootdelay",
             "ipaddr", "serverip", "silent", "stdin", "stdout", "stderr"}


def fetch(router, outdir):
    ssh = ["ssh", "-o", "ConnectTimeout=10", f"root@{router}"]
    mtd = subprocess.run(ssh + ["cat /proc/mtd"], check=True,
                         capture_output=True, text=True).stdout
    parts = {}
    for line in mtd.splitlines()[1:]:
        dev, _size, _erase, name = line.split(None, 3)
        parts[name.strip('"')] = dev.rstrip(":")
    for name in ("u-boot", "u-boot-env"):
        if name not in parts:
            print(f"check-bootloader: no '{name}' partition in /proc/mtd:\n{mtd}", file=sys.stderr)
            sys.exit(2)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "proc-mtd.txt").write_text(mtd)
    for name in ("u-boot", "u-boot-env"):
        data = subprocess.run(ssh + [f"cat /dev/{parts[name]}"], check=True,
                              capture_output=True).stdout
        (outdir / f"{name}.bin").write_bytes(data)
        print(f"fetched {name} ({parts[name]}, {len(data)} bytes) -> {outdir / (name + '.bin')}")


def check_uboot(data):
    findings = []
    print(f"\n== u-boot partition: {len(data)} bytes")
    match = None
    for digest, (desc, length) in KNOWN_UBOOT.items():
        if hashlib.sha256(data[:length]).hexdigest() == digest:
            match = (desc, length)
            break
    if match:
        desc, length = match
        print(f"   image: MATCHES {desc} (first {length} bytes)")
        tail = data[length:]
        junk = len(tail) - tail.count(0xFF)
        if junk:
            first = next(i for i, b in enumerate(tail) if b != 0xFF) + length
            print(f"   !! {junk} non-blank bytes after the image (first at 0x{first:x})")
            findings.append("data after the bootloader image")
        else:
            print(f"   tail: blank ({len(tail)} bytes of 0xff)")
    else:
        # Factory-programmed units can be padded with zeros, not 0xff.
        end = len(data.rstrip(b"\xff").rstrip(b"\x00"))
        digest = hashlib.sha256(data[:end]).hexdigest()
        if digest in SEEN_UBOOT:
            print(f"   !! not the published build; seen before: {SEEN_UBOOT[digest]}")
        else:
            print("   !! image does NOT match any known build")
        pad = data[end:]
        kind = "0xff" if pad.count(0xFF) == len(pad) else "0x00" if pad.count(0) == len(pad) else "mixed"
        print(f"   used length {end} bytes, sha256(used) {digest}; then {len(pad)} bytes of {kind} padding")
        ver = [s for s in data.split(b"\0") if b"U-Boot " in s][:1]
        if ver:
            print(f"   version string: {ver[0].decode(errors='replace').strip()}")
        findings.append("bootloader not the published build"
                        if digest in SEEN_UBOOT else "unknown bootloader image")
    return findings


def check_env(data):
    findings = []
    print(f"\n== u-boot-env partition: {len(data)} bytes")
    if data.count(0xFF) == len(data):
        print("   blank — the bootloader uses its built-in defaults")
        return findings
    if data.count(0) == len(data):
        # Seen on the dev Mango: a factory fill, not an environment. The CRC
        # fails, so U-Boot uses its built-in defaults, as for blank.
        print("   all zeros — no environment; the bootloader uses its built-in defaults")
        return findings
    stored = int.from_bytes(data[:4], "little")
    body = data[4:]
    if zlib.crc32(body) & 0xFFFFFFFF != stored:
        # Not a valid environment: U-Boot ignores it and uses its defaults,
        # but someone wrote *something* here.
        print("   !! not blank and CRC invalid — U-Boot ignores it, but it was written to")
        findings.append("non-blank, invalid environment")
        return findings
    env = {}
    for item in body.split(b"\0\0", 1)[0].split(b"\0"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            env[k.decode(errors="replace")] = v.decode(errors="replace")
    print(f"   valid environment, {len(env)} variables:")
    for k in sorted(env):
        flag = ""
        if k in EXPECTED_ENV and env[k] != EXPECTED_ENV[k]:
            flag = f"   !! expected {EXPECTED_ENV[k]!r}"
            findings.append(f"{k} changed")
        elif k in SENSITIVE and k not in EXPECTED_ENV:
            flag = "   !! not set by the stock build"
            findings.append(f"{k} set")
        print(f"     {k}={env[k]}{flag}")
    return findings


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--router", default=os.environ.get("ROUTER"))
    ap.add_argument("--dir", help="check dumps already in this directory")
    ap.add_argument("--out", default="bootloader-dumps")
    a = ap.parse_args()
    try:
        if a.dir:
            d = pathlib.Path(a.dir)
        elif a.router:
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            d = pathlib.Path(a.out) / f"{a.router}-{stamp}"
            fetch(a.router, d)
        else:
            ap.error("give ROUTER=<host> (or --router) or --dir")
        findings = check_uboot((d / "u-boot.bin").read_bytes())
        findings += check_env((d / "u-boot-env.bin").read_bytes())
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"check-bootloader: {e}", file=sys.stderr)
        sys.exit(2)
    print("\n== result:", "OK — matches the published build, nothing unexpected"
          if not findings else "LOOK AT: " + "; ".join(findings))
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
