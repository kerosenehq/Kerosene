#!/usr/bin/env python3
"""Searches a running process's whole address space for markers.

    MARKERS="m1 m2 ..." python3 -I tools/memscan.py PID

HEX_MARKERS="hex1 hex2 ..." adds binary secrets. Markers come from the
environment, never argv (argv is world-readable in
/proc). Prints how many regions and bytes were read and how many hits
were found, never a marker. Exit 0 clean, 1 hit, 2 not permitted (reading
another process's memory needs root, or ptrace rights over it)."""

import os
import re
import sys

sys.dont_write_bytecode = True


def main() -> int:
    pid = int(sys.argv[1])
    markers = [m.encode() for m in os.environ.get("MARKERS", "").split() if m]
    phrase_words = [w for w in os.environ.get("PHRASE_WORDS", "").split() if w]
    # Build phrase-derived markers covering every word without false-positiving
    # on short English words in libc / the static BIP-39 table in .rodata:
    # every adjacent space pair, JSON array pair, and numbered display line.
    for i in range(len(phrase_words) - 1):
        markers.append(f"{phrase_words[i]} {phrase_words[i + 1]}".encode())
        markers.append(f'"{phrase_words[i]}","{phrase_words[i + 1]}"'.encode())
    for i, w in enumerate(phrase_words):
        markers.append(f"{i + 1}. {w}".encode())
    long_words = sorted({w.encode() for w in phrase_words if len(w) >= 5})
    # Binary secrets (drop key seeds, master key) as hex, from the environment.
    markers += [bytes.fromhex(h) for h in os.environ.get("HEX_MARKERS", "").split() if h]
    if not markers:
        print("memscan: no markers given")
        return 2
    longest = max(len(m) for m in markers)
    regions = read = hits = 0
    try:
        maps = open(f"/proc/{pid}/maps").read().splitlines()
        mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
    except PermissionError:
        print("memscan: not permitted (run as root)")
        return 2
    for line in maps:
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+)", line)
        if not m or m.group(3)[0] != "r" or line.endswith(("[vvar]", "[vsyscall]", "[vvar_vclock]")):
            continue
        writable = len(m.group(3)) > 1 and m.group(3)[1] == "w"
        start, end = int(m.group(1), 16), int(m.group(2), 16)
        regions += 1
        tail = b""
        at = start
        while at < end:
            n = min(1 << 22, end - at)
            try:
                mem.seek(at)
                chunk = mem.read(n)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            buf = tail + chunk
            hits += sum(buf.count(mk) for mk in markers)
            # In writable memory (heap/stack/anon), also flag any 512-byte
            # window that holds 3 or more distinct new recovery words (>=5 chars).
            if writable and len(long_words) >= 3:
                present = [w for w in long_words if w in buf]
                if len(present) >= 3:
                    positions = []
                    for w in present:
                        pos = buf.find(w)
                        while pos != -1:
                            positions.append((pos, w))
                            pos = buf.find(w, pos + 1)
                    positions.sort()
                    for idx, (p0, _) in enumerate(positions):
                        seen = set()
                        for p1, w1 in positions[idx:]:
                            if p1 - p0 > 512:
                                break
                            seen.add(w1)
                            if len(seen) >= 3:
                                hits += 1
                                break
                        if hits:
                            break
            tail = buf[-(longest - 1):] if longest > 1 else b""
            read += len(chunk)
            at += len(chunk)
    print(f"memscan: {regions} regions, {read / 1e6:.1f} MB read, {hits} hit(s)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
