# AIO Bug Scanner (Android)

Versi Android dari `all_in_one_scanner.py` v2.9 — 5 metode: **CF-SSH · SNI-SSH · WS · WS-ENH · WS-SSL**.

- Tanpa library eksternal (Java murni), APK kecil.
- Tab **DNS**: SlowDNS (DNSTT) checker — query ke port 53 resolver, 1 atau bulk, tombol *Deteksi DNS Provider* (DNS yang terbaca otomatis masuk ke text area cek).
  - Pemilih **QTYPE RECORD**: tombol *📋 QTYPE* membuka seluruh nama QTYPE terdaftar IANA (102 tipe; `OPT 41` sengaja dilewati karena pseudo-record EDNS, bukan QTYPE question section). Tombol **✓ Centang Semua (sekali klik)** mencentang semua qtype sekaligus; *✕ Kosongkan* untuk reset. Probe = resolver × qtype tercentang; default tetap **TXT** agar cek SlowDNS lama tidak berubah.
  - Hasil 3 kelas: **DATA** (`NOERROR` + record tipe itu), **KOSONG** (`NOERROR`, resolver menjawab tetapi 0 record untuk tipe ini — jalur DNS tetap jalan, bukan gagal), **GAGAL** (timeout / FORMERR / NOTIMP / REFUSED / SERVFAIL / diblokir). Baris DATA dan KOSONG sejajar dan sama-sama menampilkan latency **ms**. Tombol **ℹ Info jawaban** membuka daftar probe NOERROR; ketuk satu item untuk melihat RCODE, jumlah RR, matched record, ukuran paket, flags, dan latency. File hasil memuat baris `qtype,resolver,ms,status,answer_rr,matched,bytes,detail`, **matriks QTYPE** (`qtype,record,jawab-kosong,blokir`) dan **ringkasan SUPPORT (NOERROR) vs TIDAK SUPPORT** beserta jumlah qtype berdata.
  - Verifikasi katalog: `python3 tools/check_qtypes.py` (bandingkan `Qtypes.java` dengan registry IANA & daftar uji).
- Tab **SCAN** (target, metode, progres), **HASIL** (grup domain per metode, salin/simpan TXT/CSV/bagikan), **SETTING** (bridge, CF host, SNI, port, timeout, retry, threads, banner, user-agent). Setting & daftar target tersimpan sampai diganti.

## Keamanan

- **Jangan pernah menaruh Personal Access Token GitHub di kode, commit, atau pesan.** Push lewat credential manager / SSH key yang tersimpan di mesin kamu, bukan di repo.
- Password keystore di `app/build.gradle` sebaiknya dipindah ke *GitHub Secrets*; kalau keystore lama pernah publik, buat ulang dan rotasi passwordnya.

## Build & release otomatis
1. Push semua isi folder ini ke repo GitHub (branch `main`).
2. Tab **Actions** → workflow *Build & Release APK* jalan sendiri.
3. APK muncul di tab **Releases** (`v1.0.<nomor run>`), juga di Artifacts.

Kalau release gagal dengan error izin: Settings → Actions → General → Workflow permissions → *Read and write permissions*.

`app/release.jks` dipakai untuk tanda tangan (password `aioscanner`) supaya update APK bisa menimpa versi lama.
