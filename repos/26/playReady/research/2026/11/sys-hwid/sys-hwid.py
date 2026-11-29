# syshwid.py - print the PlayReady HW/MF system ID from a .bla
#
#   python syshwid.py [file.bla ...]
#
# The ID is a length-prefixed record in the leaf certificate's trailing block:
#
#   u8  outer = 8 + inner
#   u64 filetime (LE)
#   u8  inner = 1 + constants + 12
#   u8  constants
#   u8  12      system ID
#
# A record is real only when the byte before the filetime equals inner+8. That
# check is what excludes data that merely parses as a timestamp.

import os
import sys
from datetime import datetime, timezone

EPOCH = 11_644_473_600
LO, HI = 0x01C0000000000000, 0x0200000000000000
DEFAULTS = [r"C:\ProgramData\Microsoft\PlayReady\msprcore.bla",
            r"testdata\msprcore.bla",
            r"testdata\Cache\msprcore.bla"]


def find(b):
    for i in range(1, len(b) - 20):
        ft = int.from_bytes(b[i:i + 8], "little")
        if not LO <= ft <= HI:
            continue
        inner = b[i + 8]
        if not 16 <= inner <= 80 or i + inner + 8 > len(b):
            continue
        if b[i - 1] != inner + 8:
            continue
        yield ft, b[i + inner - 4:i + inner + 8]


def scan(path):
    with open(path, "rb") as f:
        b = f.read()
    if b[:4] != b"PRKF":
        print("%s: not a PRKF" % path)
        return []
    out = list(find(b))
    if not out:
        print("%s: no length-confirmed record" % path)
    return [(path, ft, sid) for ft, sid in out]


def main(argv):
    paths = argv or [p for p in DEFAULTS if os.path.exists(p)]
    if not paths:
        sys.exit("no .bla found; pass a path")

    seen = {}
    for p in paths:
        for path, ft, sid in scan(p):
            when = datetime.fromtimestamp(ft / 10_000_000 - EPOCH,
                                          timezone.utc)
            txt = "".join(chr(c) if 32 <= c < 127 else "." for c in sid)
            print("\n%s" % path)
            print("  created  %s" % when.strftime("%Y-%m-%d %H:%M:%SZ"))
            print("  HWID     %s" % sid.hex())
            print("  text     %r" % txt)
            seen.setdefault(bytes(sid), when)

    if not seen:
        return 1
    print("\n[%d distinct]" % len(seen))
    for sid, when in seen.items():
        print("  %s  %s" % (sid.hex(), when.strftime("%Y-%m-%d %H:%M:%SZ")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
