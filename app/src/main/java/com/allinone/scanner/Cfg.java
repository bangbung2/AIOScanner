package com.allinone.scanner;

import android.content.SharedPreferences;

import java.util.HashMap;
import java.util.Map;

/** Snapshot setting (read-only, aman dipakai banyak thread). */
final class Cfg {

    static final String DEFAULT_UA = "@kopi_kapal1";

    /** Nilai default lama (untuk migrasi setting yang sudah tersimpan). */
    static final String OLD_UA = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/152.0.0.0 Mobile Safari/537.36";
    static final String OLD_PREFIX = "@Ameliallconfig";
    static final String OLD_BRIDGE = "deneva.idgarsellz.cloud";
    static final String OLD_HOST = "dz1wsoabehhmc.cloudfront.net";

    /** key, label, default, tipe (t=teks, o=teks boleh kosong, n=bilangan bulat, d=desimal), keterangan */
    static final String[][] FIELDS = {
            {"bridge_host", "Bridge / Domain SSH", "sg-1.stunnel.cc", "t",
                    "Server SSH/bridge milikmu. Dipakai SNI-SSH, WS, WS-ENH, WS-SSL"},
            {"host_header", "CF Host Header", "d37bawnvqx75hf.cloudfront.net", "t",
                    "Host header untuk metode CF-SSH"},
            {"sni", "SNI Direct", "sg-1.stunnel.cc", "t",
                    "Host SNI untuk SNI Direct (TLS server name)"},
            {"port", "Port HTTP", "80", "n",
                    "Dipakai CF-SSH, WS, WS-ENH"},
            {"port_ssl", "Port SSL", "443", "n",
                    "Dipakai SNI-SSH, WS-SSL"},
            {"timeout", "Timeout (detik)", "5.0", "d",
                    "Batas waktu tiap koneksi"},
            {"retry", "Retry (kali)", "2", "n",
                    "Jumlah percobaan per probe (1-10)"},
            {"retry_delay", "Retry delay (detik)", "0.2", "d",
                    "Jeda antar percobaan"},
            {"threads", "Threads", "200", "n",
                    "Saran: <=100 probe: 50-100 | <=500: 150-300 | <=2000: 300-500 | >2000: 500-1000 (maks 1000)"},
            {"client_banner", "Client SSH banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.17", "t",
                    "Banner SSH yang dikirim pada CF-SSH"},
            {"user_agent", "User-Agent", DEFAULT_UA, "t",
                    "Dipakai CF-SSH, WS, WS-SSL (isi seluruh User-Agent)"},
            {"ws_ua_prefix", "Prefix User-Agent (WS)", "", "o",
                    "Ditempel di depan User-Agent pada metode WS. Boleh dikosongkan"},
            {"dns_domain", "Domain tes SlowDNS", "google.com", "t",
                    "Domain yang di-query (TXT) saat cek resolver SlowDNS/DNSTT"},
            {"dns_port", "Port DNS", "53", "n",
                    "Port resolver untuk cek SlowDNS"},
            {"dns_timeout", "Timeout DNS (detik)", "3.0", "d",
                    "Batas tunggu balasan resolver"},
    };

    private final Map<String, String> v = new HashMap<>();

    static String def(String key) {
        for (String[] f : FIELDS) if (f[0].equals(key)) return f[2];
        return "";
    }

    private static String type(String key) {
        for (String[] f : FIELDS) if (f[0].equals(key)) return f[3];
        return "t";
    }

    static Cfg load(SharedPreferences sp) {
        Cfg c = new Cfg();
        for (String[] f : FIELDS) c.v.put(f[0], sp.getString(f[0], f[2]));
        return c;
    }

    String s(String k) {
        String x = v.get(k);
        if (x == null || (x.isEmpty() && !"o".equals(type(k)))) return def(k);
        return x;
    }

    int i(String k) {
        try {
            return Integer.parseInt(s(k).trim());
        } catch (Exception e) {
            return Integer.parseInt(def(k));
        }
    }

    double d(String k) {
        try {
            return Double.parseDouble(s(k).trim());
        } catch (Exception e) {
            return Double.parseDouble(def(k));
        }
    }

    int timeoutMs() {
        return (int) Math.max(500, d("timeout") * 1000);
    }

    long delayMs() {
        return (long) Math.max(0, d("retry_delay") * 1000);
    }
}
