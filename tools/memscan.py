#!/usr/bin/env python3
"""Searches a running process's whole address space for markers.

    MARKERS="m1 m2 ..." python3 -I tools/memscan.py PID

HEX_MARKERS="hex1 hex2 ..." adds binary secrets. Markers come from the
environment, never argv (argv is world-readable in
/proc). Prints how many regions and bytes were read, how many hits were
found and of which kind, never a marker. Exit 0 clean, 1 hit, 2 not
permitted (reading another process's memory needs root, or ptrace rights
over it)."""

import os
import re
import sys

sys.dont_write_bytecode = True


def program_text(maps: list[str]) -> list[bytes]:
    """The program and its libraries, as on disk: every file mapped as code."""
    fields = [line.split(None, 5) for line in maps]
    paths = {f[5] for f in fields if len(f) == 6 and "x" in f[1] and f[5].startswith("/")}
    text = []
    for path in sorted(paths):
        try:
            with open(path, "rb") as f:
                text.append(f.read())
        except OSError:
            pass  # Then its words count as hits.
    return text


def main() -> int:
    pid = int(sys.argv[1])
    # (what to call it, the bytes)
    markers = [(f"marker {i}", m.encode()) for i, m in enumerate(os.environ.get("MARKERS", "").split(), 1)]
    phrase_words = [w for w in os.environ.get("PHRASE_WORDS", "").split() if w]
    # Build phrase-derived markers covering every word without false-positiving
    # on short English words in libc / the static BIP-39 table in .rodata:
    # every adjacent space pair, JSON array pair, and numbered display line.
    phrase = []
    for i in range(len(phrase_words) - 1):
        phrase.append(f"{phrase_words[i]} {phrase_words[i + 1]}".encode())
        phrase.append(f'"{phrase_words[i]}","{phrase_words[i + 1]}"'.encode())
    for i, w in enumerate(phrase_words):
        phrase.append(f"{i + 1}. {w}".encode())
    long_words = sorted({w.encode() for w in phrase_words if len(w) >= 5})
    # Binary secrets (drop key seeds, master key) as hex, from the environment.
    hex_markers = os.environ.get("HEX_MARKERS", "").split()
    markers += [(f"binary secret {i}", bytes.fromhex(h)) for i, h in enumerate(hex_markers, 1)]
    if not markers and not phrase:
        print("memscan: no markers given")
        return 2
    regions = read = hits = 0
    kinds = set()
    try:
        maps = open(f"/proc/{pid}/maps").read().splitlines()
        mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
    except PermissionError:
        print("memscan: not permitted (run as root)")
        return 2
    # Two words of a random phrase can also be next to each other in a help
    # text or an error message. Only such pairs are left out: the other words
    # of the phrase, and every other marker, still count.
    text = program_text(maps)
    markers += [("recovery words", m) for m in phrase if not any(m in t for t in text)]
    del text
    longest = max((len(m) for _, m in markers), default=1)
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
            for kind, mk in markers:
                if n_found := buf.count(mk):
                    hits += n_found
                    kinds.add(kind)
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
                                kinds.add("recovery words")
                                break
                        if hits:
                            break
            tail = buf[-(longest - 1):] if longest > 1 else b""
            read += len(chunk)
            at += len(chunk)
    found = ": " + ", ".join(sorted(kinds)) if hits else ""
    print(f"memscan: {regions} regions, {read / 1e6:.1f} MB read, {hits} hit(s){found}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
