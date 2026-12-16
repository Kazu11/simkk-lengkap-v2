#!/usr/bin/env bash
# Langkah pipeline: pindai, lalu minta keputusan security gate. Keluar 0 bila lulus, 1 bila gagal/galat.
# Variabel: SIMKK_URL (mis. https://simkk.contoh.id), SIMKK_PROJECT_ID, SIMKK_TOKEN (rahasia pipeline proyek)
set -euo pipefail
: "${SIMKK_URL:?}" "${SIMKK_PROJECT_ID:?}" "${SIMKK_TOKEN:?}"
auth=(-H "Authorization: Bearer ${SIMKK_TOKEN}")

code=$(curl -sS -o /tmp/simkk_scan.json -w '%{http_code}' -X POST "${auth[@]}" "${SIMKK_URL}/api/webhook/${SIMKK_PROJECT_ID}")
if [ "$code" != "200" ]; then echo "Pemindaian SIMKK gagal (HTTP $code):"; cat /tmp/simkk_scan.json; exit 1; fi
cat /tmp/simkk_scan.json; echo

code=$(curl -sS -o /tmp/simkk_gate.json -w '%{http_code}' "${auth[@]}" "${SIMKK_URL}/api/projects/${SIMKK_PROJECT_ID}/gate")
cat /tmp/simkk_gate.json; echo
case "$code" in
  200) echo "Security gate: LULUS"; exit 0 ;;
  409) echo "Security gate: GAGAL (ada temuan Kritis/Tinggi berstatus Terbuka/Diproses)"; exit 1 ;;
  *)   echo "Respons tak terduga HTTP $code"; exit 1 ;;
esac
