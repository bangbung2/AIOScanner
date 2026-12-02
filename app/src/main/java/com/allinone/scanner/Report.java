package com.allinone.scanner;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Grouping v2.9: domain yang ACTIVE di 2+ metode digabung jadi 1 grup (tidak duplikat). */
final class Report {

    static final class Built {
        String summary = "";
        String targets = "";
        String csv = "";
        int active;
        int total;
        int domains;
    }

    static Built build(List<Result> results, Cfg cfg) {
        Built b = new Built();
        b.total = results.size();

        List<Result> act = new ArrayList<>();
        for (Result r : results) if (r != null && r.active()) act.add(r);
        b.active = act.size();

        TreeMap<String, TreeSet<Integer>> dm = new TreeMap<>();
        for (Result r : act) {
            TreeSet<Integer> s = dm.get(r.target);
            if (s == null) {
                s = new TreeSet<>();
                dm.put(r.target, s);
            }
            s.add(Probes.indexOf(r.method));
        }
        b.domains = dm.size();

        StringBuilder sb = new StringBuilder();
        sb.append("# ACTIVE - ")
                .append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date()))
                .append('\n');
        sb.append("# bridge=").append(cfg.s("bridge_host")).append("  sni=").append(cfg.s("sni")).append('\n');
        sb.append("ACTIVE ").append(act.size()).append(" probe / ").append(results.size()).append(" total\n");
        sb.append("Domain unik: ").append(dm.size()).append("\n\n");

        if (act.isEmpty()) {
            sb.append("0 ACTIVE.\n");
        } else {
            sb.append("Per metode:\n");
            for (int m = 0; m < Probes.ALL.length; m++) {
                int cnt = 0, dom = 0;
                for (Result r : act) if (Probes.indexOf(r.method) == m) cnt++;
                for (TreeSet<Integer> s : dm.values()) if (s.contains(m)) dom++;
                if (cnt > 0) {
                    sb.append(String.format(Locale.US, "  %-8s %4d probe (%d domain)\n",
                            Probes.LABELS[m], cnt, dom));
                }
            }
            sb.append('\n');

            LinkedHashMap<List<Integer>, List<String>> groups = new LinkedHashMap<>();
            for (Map.Entry<String, TreeSet<Integer>> e : dm.entrySet()) {
                List<Integer> key = new ArrayList<>(e.getValue());
                List<String> l = groups.get(key);
                if (l == null) {
                    l = new ArrayList<>();
                    groups.put(key, l);
                }
                l.add(e.getKey());
            }
            List<List<Integer>> keys = new ArrayList<>(groups.keySet());
            Collections.sort(keys, new Comparator<List<Integer>>() {
                @Override
                public int compare(List<Integer> a, List<Integer> b2) {
                    if (a.size() != b2.size()) return b2.size() - a.size();
                    for (int i = 0; i < a.size(); i++) {
                        int c = a.get(i) - b2.get(i);
                        if (c != 0) return c;
                    }
                    return 0;
                }
            });
            for (List<Integer> key : keys) {
                StringBuilder lab = new StringBuilder();
                for (int idx : key) {
                    if (lab.length() > 0) lab.append(" + ");
                    lab.append(Probes.LABELS[idx]);
                }
                List<String> ds = groups.get(key);
                sb.append("\u2500\u2500 ").append(lab).append(" (").append(ds.size()).append(") \u2500\u2500\n");
                for (String d : ds) sb.append(d).append('\n');
                sb.append('\n');
            }
        }
        b.summary = sb.toString().trim() + "\n";

        StringBuilder tg = new StringBuilder();
        for (String d : dm.keySet()) tg.append(d).append('\n');
        b.targets = tg.toString();

        StringBuilder csv = new StringBuilder();
        csv.append("target,method,port,verdict,rtt_ms,fp_md5,fp_sha256,ssh_banner,http_status,tls_version\n");
        for (Result r : act) {
            csv.append(q(r.target)).append(',')
                    .append(q(r.method)).append(',')
                    .append(q(String.valueOf(r.port))).append(',')
                    .append(q(r.verdict)).append(',')
                    .append(q(String.valueOf(Math.round(r.rttMs)))).append(',')
                    .append(q(r.fpMd5)).append(',')
                    .append(q(r.fpSha256)).append(',')
                    .append(q(r.sshBanner)).append(',')
                    .append(q(r.httpStatus)).append(',')
                    .append(q(r.tlsVersion)).append('\n');
        }
        b.csv = csv.toString();
        return b;
    }

    private static String q(String s) {
        return "\"" + (s == null ? "" : s.replace("\"", "\"\"")) + "\"";
    }
}
