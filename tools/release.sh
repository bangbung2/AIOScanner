#!/usr/bin/env bash
# Rilis AIOScanner ke GitHub: push branch main, lalu workflow Actions
# otomatis build APK release. Token TIDAK ditulis ke repo: ambil dari .env.
# Pemakaian:
#   cp .env.example .env   # isi GH_TOKEN dengan token milikmu
#   bash tools/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -f .env ]; then
  set -a; . ./.env; set +a
fi
TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [ -z "$TOKEN" ]; then
  echo "Isi GH_TOKEN di file .env dulu (lihat .env.example). Jangan tempel token ke kode."
  exit 1
fi

REPO="bangbung2/AIOScanner"
echo "Cek izin token ke $REPO (token tidak ditampilkan)..."
if ! curl -sS -H "Authorization: Bearer $TOKEN" \
     -H "Accept: application/vnd.github+json" \
     "https://api.github.com/repos/$REPO" \
     | python3 -c "import sys,json; d=json.load(sys.stdin); p=d.get('permissions') or {}; sys.exit(0 if p.get('push') else 3)"; then
  echo "Token tidak punya akses push ke $REPO, atau sudah dicabut. Buat token baru dengan scope repo."
  exit 1
fi

echo "Fetch origin/main (fast-forward saja)..."
git fetch origin main
if ! git merge-base --is-ancestor origin/main HEAD; then
  echo "Bukan fast-forward ke origin/main — dibatalkan, jangan force push."
  exit 1
fi

echo "Push main ke origin..."
git -c http.extraHeader="Authorization: Bearer $TOKEN" push origin main

echo
echo "Selesai. Pantau build APK: https://github.com/$REPO/actions"
echo "Tips keamanan: token yang pernah terkirim ke chat sebaiknya dicabut/rotate setelah rilis."
