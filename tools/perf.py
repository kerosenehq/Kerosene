"""Performance pass: Kerosene's performance targets, measured through the real
server on this machine.

    python3 -I tools/perf.py            (builds release binaries first)
    python3 -I tools/perf.py --no-build --reuse   (keep the populated vault)

Creates target/perf (a vault with 1,000,000 index entries, a 2 GiB file,
a photo and a video), starts `kerosene serve`, and times each operation
over one kept-alive HTTPS connection, as a browser would, so TLS handshakes
are not counted. Prints a table against the targets and writes
target/perf/results.json. Needs ffmpeg with an H.264 encoder (libopenh264 or libx264).

Photo-grid scrolling (60 fps with 100,000 photos) is measured separately
by tools/ui/photos_scroll.mjs.
"""

import http.client
import json
import os
import shutil
import ssl
import statistics
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
W = ROOT / "target" / "perf"
BIN = ROOT / "target" / "release" / "kerosene"
PASS = "perf pass password"
PORT = 18493
BIG = 2 * 1024**3


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, cwd=ROOT, **kw)


def memlock_flags():
    import resource

    soft, _ = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    if os.geteuid() == 0 or soft == resource.RLIM_INFINITY or soft >= 1024**3:
        return []
    return ["--allow-unlocked-memory"]


LOCK = memlock_flags()


def k(*args, password=None):
    cmd = [str(BIN), "--data", str(W / "v"), *LOCK, *args]
    if password is None:
        return run(*cmd, capture_output=True)
    r, w = os.pipe()
    os.write(w, (password + "\n").encode())
    os.close(w)
    try:
        return run(*cmd[:3], *LOCK, "--password-fd", str(r), *args, pass_fds=(r,), capture_output=True)
    finally:
        os.close(r)


class Api:
    def __init__(self):
        ctx = ssl.create_default_context(cafile=str(W / "v" / "tls" / "ca.crt"))
        self.conn = http.client.HTTPSConnection("localhost", PORT, context=ctx, timeout=600)
        self.cookie = ""

    def request(self, method, path, body=None, headers=None, discard=False):
        h = {"X-Kerosene": "1", "Host": f"localhost:{PORT}"}
        if self.cookie:
            h["Cookie"] = self.cookie
        h.update(headers or {})
        t = time.perf_counter()
        self.conn.request(method, path, body=body, headers=h)
        resp = self.conn.getresponse()
        if discard:  # large downloads: count, do not keep
            n = 0
            while chunk := resp.read(1 << 20):
                n += len(chunk)
            data = n.to_bytes(8, "big")
        else:
            data = resp.read()
        ms = (time.perf_counter() - t) * 1000
        for k_, v in resp.getheaders():
            if k_.lower() == "set-cookie":
                self.cookie = v.split(";", 1)[0]
        if resp.status >= 400:
            raise RuntimeError(f"{method} {path}: {resp.status} {data[:200]!r}")
        return data, ms

    def json(self, method, path, body=None):
        data, ms = self.request(method, path, body, {"Content-Type": "application/json"} if body else None)
        return json.loads(data), ms


def median(api, path, reps=15, warm=3):
    times = [api.request("GET", path)[1] for _ in range(warm + reps)][warm:]
    return statistics.median(times)


def upload(api, name, path, size):
    up, _ = api.json("POST", "/api/uploads", json.dumps({"parent": 1, "name": name, "size": size}))
    with open(path, "rb") as f:
        data, ms = api.request("PATCH", f"/api/uploads/{up['id']}", body=f, headers={
            "Upload-Offset": "0", "Content-Length": str(size), "Content-Type": "application/octet-stream"})
    return json.loads(data)["node"]["id"], ms


def wait_media(api):
    for _ in range(600):
        if api.json("GET", "/api/photos/buckets")[0]["pending"] == 0:
            return
        time.sleep(0.2)
    raise RuntimeError("media jobs did not finish")


def main():
    if "--no-build" not in sys.argv:
        run("cargo", "build", "--release", "-q", "-p", "kerosene")
        run("cargo", "build", "--release", "-q", "-p", "kerosene-vault", "--example", "populate")
        run("cargo", "build", "--release", "-q", "-p", "kerosene-media", "--example", "sample_jpeg")
    print(f"memory: {'locked' if not LOCK else 'NOT locked (memlock limit too low)'}", flush=True)
    # --reuse keeps a vault an earlier run populated (filling 1M entries
    # takes minutes); it must not hold the files uploaded below.
    if "--reuse" in sys.argv and (W / "v" / "vault.header").exists():
        print("reusing the populated vault in target/perf", flush=True)
    else:
        shutil.rmtree(W, ignore_errors=True)
        W.mkdir(parents=True)
        k("init", password=PASS)
        populate = ROOT / "target" / "release" / "examples" / "populate"
        print("populating 1,000,000 index entries...", flush=True)
        t = time.time()
        run(str(populate), str(W / "v"), PASS, "10000", capture_output=True)
        run(str(populate), str(W / "v"), PASS, "990000", capture_output=True)
        print(f"  {time.time() - t:.0f} s", flush=True)

    # Inputs.
    big = W / "big.bin"
    with open(big, "wb") as f:
        chunk = os.urandom(1 << 20)
        for _ in range(BIG >> 20):
            f.write(chunk)
    photo = W / "photo.jpg"
    run(str(ROOT / "target/release/examples/sample_jpeg"), str(photo), "2024:05:06 07:08:09", "4000", "3000", "1", "1")
    video = W / "video.mp4"
    encoders = subprocess.run(["ffmpeg", "-hide_banner", "-encoders"], capture_output=True, text=True).stdout
    h264 = next(e for e in ("libopenh264", "libx264") if e in encoders)
    run("ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
        "testsrc2=size=1920x1080:rate=30:duration=60", "-c:v", h264, "-b:v", "8M", str(video))

    # Process start to unlock page.
    log = open(W / "serve.log", "w")
    t0 = time.perf_counter()
    server = subprocess.Popen([str(BIN), "--data", str(W / "v"), *LOCK, "serve", "--listen", f"127.0.0.1:{PORT}"],
                              cwd=ROOT, stdout=log, stderr=log)
    ctx = ssl.create_default_context(cafile=str(W / "v" / "tls" / "ca.crt"))
    start_ms = None
    for _ in range(2000):
        try:
            c = http.client.HTTPSConnection("localhost", PORT, context=ctx, timeout=2)
            c.request("GET", "/")
            if c.getresponse().status == 200:
                start_ms = (time.perf_counter() - t0) * 1000
                break
        except OSError:
            time.sleep(0.002)
    try:
        api = Api()
        _, unlock_ms = api.request("POST", "/api/unlock", body=PASS.encode())
        root, _ = api.json("GET", "/api/nodes?parent=1")
        folder = next(n["id"] for n in root["children"] if n["name"] == "10000 items")
        list_ms = median(api, f"/api/nodes?parent={folder}")
        search = {q: median(api, f"/api/search?q={urllib.parse.quote(q)}&limit=200", reps=10)
                  for q in ["IMG_0001", "notes", "Clip 99", "zzzz"]}

        big_id, up_ms = upload(api, "big.bin", big, BIG)
        got, down_ms = api.request("GET", f"/api/files/{big_id}/content", discard=True)
        assert int.from_bytes(got, "big") == BIG, "short download"

        photo_id, _ = upload(api, "photo.jpg", photo, photo.stat().st_size)
        vid_id, _ = upload(api, "video.mp4", video, video.stat().st_size)
        wait_media(api)
        _, thumb_uncached = api.request("GET", f"/api/files/{photo_id}/thumb?size=320")
        thumb_cached = median(api, f"/api/files/{photo_id}/thumb?size=320")
        _, preview_uncached = api.request("GET", f"/api/files/{photo_id}/thumb?size=1920")
        vsize = video.stat().st_size
        mid = vsize // 2
        _, seek_ms = api.request("GET", f"/api/files/{vid_id}/content",
                                 headers={"Range": f"bytes={mid}-{mid + (1 << 20) - 1}"})
    finally:
        server.terminate()
        server.wait(timeout=30)

    mbps = lambda ms: BIG / 1e6 / (ms / 1000)
    rows = [
        ("Upload throughput (2 GiB, localhost)", f"{mbps(up_ms):.0f} MB/s", ">= 110 MB/s", mbps(up_ms) >= 110),
        ("Download throughput (2 GiB, localhost)", f"{mbps(down_ms):.0f} MB/s", ">= 110 MB/s", mbps(down_ms) >= 110),
        ("Folder listing, 10,000 items", f"{list_ms:.1f} ms", "< 50 ms", list_ms < 50),
        *[(f"Name search over 1M names: {q!r}", f"{v:.1f} ms", "< 30 ms", v < 30) for q, v in search.items()],
        ("Grid thumbnail, cached", f"{thumb_cached:.2f} ms", "< 5 ms", thumb_cached < 5),
        ("Grid thumbnail, not cached", f"{thumb_uncached:.2f} ms", "< 20 ms", thumb_uncached < 20),
        ("Preview 1920 px, not cached", f"{preview_uncached:.2f} ms", "(no target)", True),
        ("Video seek: 1 MiB at the middle (server part)", f"{seek_ms:.1f} ms", "< 300 ms", seek_ms < 300),
        ("Process start to unlock page", f"{start_ms:.0f} ms", "< 200 ms", start_ms is not None and start_ms < 200),
        ("Unlock (Argon2id)", f"{unlock_ms:.0f} ms", "about 1 s", 500 <= unlock_ms <= 2000),
    ]
    width = max(len(r[0]) for r in rows)
    for name, got, target, ok in rows:
        print(f"{'PASS' if ok else 'MISS'}  {name:<{width}}  {got:>12}  {target}")
    (W / "results.json").write_text(json.dumps(
        [{"name": n, "measured": g, "target": t, "ok": o} for n, g, t, o in rows], indent=1))
    big.unlink()
    return 0 if all(r[3] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
