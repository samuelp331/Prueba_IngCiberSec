#!/usr/bin/env bash
# Regenerate VAPT_REPORT.pdf from VAPT_REPORT.md.
# Requires: pandoc + a Chrome/Chromium binary (headless print-to-pdf).
set -euo pipefail
cd "$(dirname "$0")"

CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser)}"

pandoc VAPT_REPORT.md -f gfm -t html5 --standalone --embed-resources \
  -V pagetitle="Reporte VAPT - FleetSec Demo" -c pdf.css -o vapt_report.html

"$CHROME" --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer \
  --user-data-dir="$(mktemp -d)" \
  --print-to-pdf="VAPT_REPORT.pdf" "file://$PWD/vapt_report.html"

echo "Generated: $(ls -la VAPT_REPORT.pdf)"
