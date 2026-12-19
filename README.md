# AIO Bug Scanner (Android)

Versi Android dari `all_in_one_scanner.py` v2.9 — 5 metode: **CF-SSH · SNI-SSH · WS · WS-ENH · WS-SSL**.

- Tanpa library eksternal (Java murni), APK kecil.
- Tab **DNS**: SlowDNS (DNSTT) checker — query ke port 53 resolver, 1 atau bulk, tombol *Deteksi DNS Provider* (DNS yang terbaca otomatis masuk ke text area cek).
  - Pemilih **QTYPE RECORD**: tombol *📋 QTYPE* membuka daftar jenis record DNS (A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA, ANY, … ±90 tipe). Tombol **✓ Centang Semua (sekali klik)** mencentang semua qtype sekaligus; *✕ Kosongkan* untuk reset. Probe = resolver × qtype tercentang; default tetap **TXT** agar cek SlowDNS lama tidak berubah. Hasil dikelompokkan per resolver dengan daftar qtype yang menjawab.
- Tab **SCAN** (target, metode, progres), **HASIL** (grup domain per metode, salin/simpan TXT/CSV/bagikan), **SETTING** (bridge, CF host, SNI, port, timeout, retry, threads, banner, user-agent). Setting & daftar target tersimpan sampai diganti.

## Build & release otomatis
1. Push semua isi folder ini ke repo GitHub (branch `main`).
2. Tab **Actions** → workflow *Build & Release APK* jalan sendiri.
3. APK muncul di tab **Releases** (`v1.0.<nomor run>`), juga di Artifacts.

Kalau release gagal dengan error izin: Settings → Actions → General → Workflow permissions → *Read and write permissions*.

`app/release.jks` dipakai untuk tanda tangan (password `aioscanner`) supaya update APK bisa menimpa versi lama.
