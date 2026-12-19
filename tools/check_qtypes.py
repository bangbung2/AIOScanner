#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Verifikasi katalog QTYPE di app/src/main/java/com/allinone/scanner/Qtypes.java.

Sumber kebenaran: IANA DNS Resource Record Types
(https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml, tabel RR Type).
OPT (41) sengaja TIDAK dimasukkan: itu pseudo-record EDNS di header,
bukan QTYPE yang sah di question section; resolver akan balas FORMERR.

Pakai:
    python3 tools/check_qtypes.py            # bandingkan vs baseline bawaan + daftar user
    python3 tools/check_qtypes.py --live     # unduh tabel IANA terbaru dan bandingkan juga
"""
import re, sys, urllib.request, html, os.path as P

ROOT = P.dirname(P.dirname(P.abspath(__file__)))
QTYPES_JAVA = P.join(ROOT, "app/src/main/java/com/allinone/scanner/Qtypes.java")

# Baseline IANA per 2026-12 (tabel RR Type pada halaman dns-parameters).
# (kode, nama). Dikecuali: 41 OPT (pseudo EDNS), range Unassigned/Private use/Reserved.
IANA = [
    (1, "A"), (2, "NS"), (3, "MD"), (4, "MF"), (5, "CNAME"), (6, "SOA"),
    (7, "MB"), (8, "MG"), (9, "MR"), (10, "NULL"), (11, "WKS"), (12, "PTR"),
    (13, "HINFO"), (14, "MINFO"), (15, "MX"), (16, "TXT"), (17, "RP"),
    (18, "AFSDB"), (19, "X25"), (20, "ISDN"), (21, "RT"), (22, "NSAP"),
    (23, "NSAP-PTR"), (24, "SIG"), (25, "KEY"), (26, "PX"), (27, "GPOS"),
    (28, "AAAA"), (29, "LOC"), (30, "NXT"), (31, "EID"), (32, "NIMLOC"),
    (33, "SRV"), (34, "ATMA"), (35, "NAPTR"), (36, "KX"), (37, "CERT"),
    (38, "A6"), (39, "DNAME"), (40, "SINK"), (42, "APL"), (43, "DS"),
    (44, "SSHFP"), (45, "IPSECKEY"), (46, "RRSIG"), (47, "NSEC"), (48, "DNSKEY"),
    (49, "DHCID"), (50, "NSEC3"), (51, "NSEC3PARAM"), (52, "TLSA"), (53, "SMIMEA"),
    (54, "DELEGPARAM"), (55, "HIP"), (56, "NINFO"), (57, "RKEY"), (58, "TALINK"),
    (59, "CDS"), (60, "CDNSKEY"), (61, "OPENPGPKEY"), (62, "CSYNC"),
    (63, "ZONEMD"), (64, "SVCB"), (65, "HTTPS"), (66, "DSYNC"), (67, "HHIT"),
    (68, "BRID"), (69, "UNECE"), (70, "ISO"), (99, "SPF"), (100, "UINFO"),
    (101, "UID"), (102, "GID"), (103, "UNSPEC"), (104, "NID"), (105, "L32"),
    (106, "L64"), (107, "LP"), (108, "EUI48"), (109, "EUI64"), (128, "NXNAME"),
    (249, "TKEY"), (250, "TSIG"), (251, "IXFR"), (252, "AXFR"), (253, "MAILB"),
    (254, "MAILA"), (255, "ANY"), (256, "URI"), (257, "CAA"), (258, "AVC"),
    (259, "DOA"), (260, "AMTRELAY"), (261, "RESINFO"), (262, "WALLET"),
    (263, "CLA"), (264, "IPN"), (265, "AIDISCA"), (266, "AIINDEX"),
    (32768, "TA"), (32769, "DLV"), (61440, "DELEG"),
]

# Daftar yang ditempel user di chat (urut sesuai pesan), uppercase-normalized.
USER_LIST = """A SOA NS CNAME MR WKS MX MINFO RP NSAP KEY SIG TXT PX GPOS AAAA NXT EID ATMA
LOC SRV MF NIMLOC MD RT PTR IPSECKEY DS NAPTR NULL RRSIG CERT MB DHCID X25 DNSKEY
NINFO NSEC3 KX NSEC3PARAM AFSDB SMIMEA CDS CDNSKEY TALINK HIP SVCB ISDN SINK
OPENPGPKEY NSEC HINFO APL A6 HHIT DNAME TLSA BRID ZONEMD MG CSYNC NSAP-PTR HTTPS
L64 GID TSIG EUI64 NID MAILB UNECE RKEY SPF L32 DSYNC TKEY URI WALLET EUI48 ANY
SSHFP CAA AXFR IXFR UNSPEC MAILA AMTRELAY CLA TA ISO RESINFO UINFO AVC DOA IPN
UID LP DLV""".split()


def parse_java():
    src = open(QTYPES_JAVA, encoding="utf-8").read()
    rows = re.findall(r'\{"([A-Z0-9\-]+)",\s*"(\d+)"\}', src)
    out = {}
    for label, code in rows:
        code = int(code)
        if label in out:
            print(f"[DUP] label {label} muncul lebih dari sekali")
        out[label] = code
    return out


def live_iana():
    url = "https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml"
    raw = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "replace")
    tables = re.findall(r"<table[^>]*>(.*?)</table>", raw, re.S | re.I)
    rows = []
    for t in tables:
        heads = [re.sub(r"<[^>]+>", "", h).strip()
                 for h in re.findall(r"<th[^>]*>(.*?)</th>", t, re.S | re.I)]
        if "TYPE" not in heads:
            continue
        for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", t, re.S | re.I)[1:]:
            cs = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip()
                  for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, re.S | re.I)]
            if len(cs) < 2:
                continue
            name, val = cs[0], cs[1]
            if not val.isdigit() or not re.fullmatch(r"[A-Z0-9\-*]+", name):
                continue
            code = int(val)
            if code in (41,) or code >= 65280:
                continue
            rows.append((code, "ANY" if name == "*" else name))
        break
    return rows


def main():
    repo = parse_java()
    iana = {n: c for c, n in IANA}  # nama -> kode

    print(f"Repo Qtypes.TABLE : {len(repo)} entri")
    print(f"IANA baseline     : {len(iana)} tipe (OPT 41 dikecualikan)")
    print(f"User list         : {len(USER_LIST)} label")
    print("=" * 64)

    missing = sorted((c, n) for c, n in IANA if n not in repo)
    if missing:
        print(f"MISSING di repo ({len(missing)}):")
        for c, n in missing:
            print(f"  + {n:<12} {c}")
    else:
        print("OK: semua nama IANA baseline sudah ada di repo.")

    # cek kecocokan kode
    mism = [(n, repo[n], iana[n]) for n in repo if n in iana and repo[n] != iana[n]]
    if mism:
        print(f"\nKODE SALAH ({len(mism)}):")
        for n, got, want in mism:
            print(f"  ! {n}: repo={got} IANA={want}")
    else:
        print("OK: kode yang cocok dengan IANA semuanya benar.")

    extra = sorted(set(repo) - set(iana))
    if extra:
        print(f"\nDi repo tapi bukan IANA baseline ({len(extra)}): " + ", ".join(extra))

    umiss = [u for u in USER_LIST if u not in repo]
    if umiss:
        print(f"\nLabel user belum ada di repo ({len(umiss)}): " + ", ".join(umiss))
    else:
        print("OK: semua label user tercakup di repo.")

    live_ok = True
    if "--live" in sys.argv:
        live = dict((n, c) for c, n in live_iana())
        lmiss = sorted(n for n, c in live.items() if n not in repo)
        print("\n--live IANA--")
        print(f"IANA live: {len(live)} nama")
        if lmiss:
            live_ok = False
            print("BELUM ADA di repo:", ", ".join(lmiss))
        else:
            print("OK: repo mencakup semua nama IANA live.")
        lmism = [(n, repo[n], live[n]) for n in repo if n in live and repo[n] != live[n]]
        if lmism:
            live_ok = False
            for n, g, w in lmism:
                print(f"  ! {n}: repo={g} live={w}")

    print("=" * 64)
    ok = not missing and not mism and not umiss and live_ok
    print("RESULT:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
