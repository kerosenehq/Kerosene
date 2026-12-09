#!/usr/bin/env bash
# Builds Kerosene Verify for Chromium and Firefox, holding the release
# public keys from PUBLIC.json (kerosene-release keygen writes it).
#   tools/build_extension.sh PUBLIC.json OUT [--protect ORIGIN]...
#     -> OUT/chromium, OUT/firefox; each ORIGIN protected from install on
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -ge 2 ]] || { echo "usage: $0 PUBLIC.json OUT [--protect ORIGIN]..."; exit 2; }
presets=()
for ((i = 3; i <= $#; i++)); do
  [[ ${!i} == --protect ]] || { echo "unknown argument ${!i}"; exit 2; }
  i=$((i + 1))
  presets+=("${!i}")
done
keys=$(realpath "$1")
out=$(realpath -m "$2")
rm -rf "$out"
mkdir -p "$out/common"
extension/verifier/build.sh "$out/common" > /dev/null
for b in chromium firefox; do
  mkdir -p "$out/$b"
  cp extension/*.js extension/*.html extension/*.css extension/icon.png "$out/$b/"
  cp "$out/common/mldsa_verify.wasm" "$out/$b/"
  cp "$keys" "$out/$b/keys.json"
  cp LICENSE "$out/$b/LICENSE"
  if ((${#presets[@]})); then
    python3 -I -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${presets[@]}" > "$out/$b/preset.json"
  fi
  python3 -I - "$b" extension/manifest.json "$out/$b/manifest.json" <<'PY'
import json, sys
b, src, dst = sys.argv[1:]
m = json.load(open(src))
if b == "chromium":
    m["permissions"] = [p for p in m["permissions"] if p not in ("webRequest", "webRequestBlocking")]
    m["background"] = {"service_worker": "background.js", "type": "module"}
    del m["browser_specific_settings"]
else:
    # webNavigation is only used by the Chromium debugger path.
    m["permissions"] = [p for p in m["permissions"] if p not in ("debugger", "declarativeNetRequest", "webNavigation")] + ["webRequestFilterResponse"]
    m["background"] = {"scripts": ["background.js"], "type": "module"}
    del m["web_accessible_resources"]
json.dump(m, open(dst, "w"), indent=2)
PY
  # The gate page exists only for the Chromium debugger path.
  if [[ "$b" == firefox ]]; then rm -f "$out/$b/gate.html" "$out/$b/gate.js"; fi
done
rm -rf "$out/common"
echo "built $out/chromium and $out/firefox"
