package com.allinone.scanner;

/**
 * Katalog QTYPE / record DNS (IANA). Dipakai tab DNS SlowDNS:
 * user mencentang jenis record yang mau dikueri, lalu tombol
 * "Centang Semua" mengaktifkan semuanya sekali klik.
 *
 * Setiap entri {label, kode qtype}. Kode dipakai membangun paket UDP DNS.
 */
final class Qtypes {

    /** label, kode qtype (big-endian di paket DNS). Urutan boleh diubah, jangan duplikat label. */
    /**
     * Katalog QTYPE DNS dari registry IANA (dns-parameters, RR Type).
     * OPT(41) sengaja tidak masuk: itu pseudo-record EDNS di header, bukan
     * QTYPE question section; resolver balas FORMERR kalau dikueri.
     * Urutan naik kode. Verifikasi otomatis: tools/check_qtypes.py.
     */
    static final String[][] TABLE = {
            {"A", "1"}, {"NS", "2"}, {"MD", "3"}, {"MF", "4"}, {"CNAME", "5"},
            {"SOA", "6"}, {"MB", "7"}, {"MG", "8"}, {"MR", "9"}, {"NULL", "10"},
            {"WKS", "11"}, {"PTR", "12"}, {"HINFO", "13"}, {"MINFO", "14"}, {"MX", "15"},
            {"TXT", "16"}, {"RP", "17"}, {"AFSDB", "18"}, {"X25", "19"}, {"ISDN", "20"},
            {"RT", "21"}, {"NSAP", "22"}, {"NSAP-PTR", "23"}, {"SIG", "24"}, {"KEY", "25"},
            {"PX", "26"}, {"GPOS", "27"}, {"AAAA", "28"}, {"LOC", "29"}, {"NXT", "30"},
            {"EID", "31"}, {"NIMLOC", "32"}, {"SRV", "33"}, {"ATMA", "34"}, {"NAPTR", "35"},
            {"KX", "36"}, {"CERT", "37"}, {"A6", "38"}, {"DNAME", "39"}, {"SINK", "40"},
            {"APL", "42"}, {"DS", "43"}, {"SSHFP", "44"}, {"IPSECKEY", "45"}, {"RRSIG", "46"},
            {"NSEC", "47"}, {"DNSKEY", "48"}, {"DHCID", "49"}, {"NSEC3", "50"}, {"NSEC3PARAM", "51"},
            {"TLSA", "52"}, {"SMIMEA", "53"}, {"DELEGPARAM", "54"}, {"HIP", "55"}, {"NINFO", "56"},
            {"RKEY", "57"}, {"TALINK", "58"}, {"CDS", "59"}, {"CDNSKEY", "60"}, {"OPENPGPKEY", "61"},
            {"CSYNC", "62"}, {"ZONEMD", "63"}, {"SVCB", "64"}, {"HTTPS", "65"}, {"DSYNC", "66"},
            {"HHIT", "67"}, {"BRID", "68"}, {"UNECE", "69"}, {"ISO", "70"},
            {"SPF", "99"}, {"UINFO", "100"}, {"UID", "101"}, {"GID", "102"}, {"UNSPEC", "103"},
            {"NID", "104"}, {"L32", "105"}, {"L64", "106"}, {"LP", "107"}, {"EUI48", "108"},
            {"EUI64", "109"}, {"NXNAME", "128"},
            {"TKEY", "249"}, {"TSIG", "250"}, {"IXFR", "251"}, {"AXFR", "252"},
            {"MAILB", "253"}, {"MAILA", "254"}, {"ANY", "255"}, {"URI", "256"}, {"CAA", "257"},
            {"AVC", "258"}, {"DOA", "259"}, {"AMTRELAY", "260"}, {"RESINFO", "261"},
            {"WALLET", "262"}, {"CLA", "263"}, {"IPN", "264"}, {"AIDISCA", "265"}, {"AIINDEX", "266"},
            {"TA", "32768"}, {"DLV", "32769"}, {"DELEG", "61440"}
    };

    static final String[] LABELS;
    static final int[] CODES;

    static {
        LABELS = new String[TABLE.length];
        CODES = new int[TABLE.length];
        for (int i = 0; i < TABLE.length; i++) {
            LABELS[i] = TABLE[i][0];
            CODES[i] = Integer.parseInt(TABLE[i][1]);
        }
    }

    /** Kode qtype dari label; -1 kalau tidak dikenal (jangan diam-diam jadi TXT). */
    static int code(String label) {
        if (label == null) return -1;
        for (int i = 0; i < LABELS.length; i++) {
            if (LABELS[i].equalsIgnoreCase(label)) return CODES[i];
        }
        return -1;
    }

    /** Indeks label di katalog, -1 kalau tidak ada. */
    static int indexOf(String label) {
        if (label == null) return -1;
        for (int i = 0; i < LABELS.length; i++) {
            if (LABELS[i].equalsIgnoreCase(label)) return i;
        }
        return -1;
    }

    private Qtypes() {
    }
}
