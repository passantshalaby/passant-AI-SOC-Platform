#!/usr/bin/env bash
# Build the browser-only version of SENTINEL (for GitHub Pages).
#
#   bash pages/build.sh _site
#
# Output: the dashboard (frontend/) + the Python code it runs in the browser
# (py/) + pages/static-bridge.js, which starts Python with Pyodide and answers
# the dashboard's /api/v1 requests. GitHub Actions runs this on every push
# (.github/workflows/pages.yml); you can also run it locally and open the
# result with:  python -m http.server -d _site 8080
set -euo pipefail

OUT="${1:-_site}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

rm -rf "$OUT"
mkdir -p "$OUT/py"

cp "$ROOT/frontend/style.css" "$ROOT/frontend/app.js" "$OUT/"
cp "$ROOT/pages/static-bridge.js" "$OUT/"

# Load the bridge before app.js, so it can answer app.js's API requests.
sed 's|<script src="app.js"></script>|<script src="static-bridge.js"></script>\n  <script src="app.js"></script>|' \
  "$ROOT/frontend/index.html" > "$OUT/index.html"
grep -q 'static-bridge.js' "$OUT/index.html" || { echo "bridge not injected" >&2; exit 1; }

# The Python code that runs in the browser (no FastAPI/uvicorn needed there).
cd "$ROOT"
for f in static_api.py \
         data_collection/__init__.py data_collection/simulator.py \
         ai_detection/__init__.py ai_detection/train.py ai_detection/detector.py \
         threat_intelligence/__init__.py threat_intelligence/analyzer.py \
         threat_intelligence/sample_ioc_feed.json \
         backend/__init__.py backend/database.py backend/pipeline.py \
         backend/playbooks.py backend/security.py backend/schemas.py backend/service.py; do
  mkdir -p "$OUT/py/$(dirname "$f")"
  cp "$f" "$OUT/py/$f"
done

touch "$OUT/.nojekyll"   # serve files as they are (no Jekyll processing)
echo "Built $OUT"
