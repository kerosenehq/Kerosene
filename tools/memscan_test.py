#!/usr/bin/env python3
"""Tests tools/memscan.py against a process that holds known text.

    python3 -I tools/memscan_test.py"""

import os
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
SCANNER = pathlib.Path(__file__).resolve().parent / "memscan.py"
# The process keeps what it is given in memory until its input closes. It lets
# any process read it (PR_SET_PTRACER): some systems allow only its parents to.
HOLD = """
import ctypes, sys
ctypes.CDLL(None).prctl(0x59616D61, ctypes.c_ulong(-1), 0, 0, 0)
held = sys.stdin.readline().encode()
print("ready", flush=True)
sys.stdin.read()
"""
SECRET = "Qz7secretmarker"
WORDS = "abandon zebra ladder oxygen wagon"


def scan(held: str, **markers: str) -> tuple[int, str]:
    """Scans a process that holds `held`, without giving it the markers."""
    with subprocess.Popen(
        [sys.executable, "-I", "-c", HOLD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as p:
        p.stdin.write(held + "\n")
        p.stdin.flush()
        assert p.stdout.readline() == "ready\n"
        out = subprocess.run(
            [sys.executable, "-I", str(SCANNER), str(p.pid)],
            env={**os.environ, **markers},
            capture_output=True,
            text=True,
        )
        p.stdin.close()
    assert out.returncode in (0, 1), out.stdout + out.stderr
    return out.returncode, out.stdout


def main() -> int:
    failed = 0

    def check(what: str, want: int, kind: str, held: str, **markers: str) -> None:
        nonlocal failed
        code, out = scan(held, **markers)
        shown = any(v in out for m in markers.values() for v in m.split())
        ok = code == want and kind in out and not shown
        failed += not ok
        print("ok  " if ok else "FAIL", what)
        if not ok:
            print(f"     exit {code}, printed a marker: {shown}\n     {out}")

    # Every process maps the C library, which has "No such file or directory".
    check("words of the program's own text are no leak", 0, "", "nothing", PHRASE_WORDS="such file")
    check("they do not hide the rest of the phrase", 1, "recovery words", "zebra such", PHRASE_WORDS="zebra such file")
    check("a marker counts even if the program has it", 1, "marker 1", "nothing", MARKERS="directory")
    check("nothing held", 0, "", "nothing", MARKERS=SECRET, PHRASE_WORDS=WORDS, HEX_MARKERS="00112233445566778899aabb")
    check("a marker", 1, "marker 2", SECRET, MARKERS=f"Qz7other {SECRET}")
    check("two words of the phrase", 1, "recovery words", "x ladder oxygen x", PHRASE_WORDS=WORDS)
    check("two words as JSON", 1, "recovery words", '["ladder","oxygen"]', PHRASE_WORDS=WORDS)
    check("a numbered word", 1, "recovery words", "3. ladder", PHRASE_WORDS=WORDS)
    check("words close together", 1, "recovery words", "wagon, ladder, zebra", PHRASE_WORDS=WORDS)
    check("a binary secret", 1, "binary secret 1", "Qz7binary", HEX_MARKERS=b"Qz7binary".hex())
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
