package com.allinone.scanner;

/** Hasil satu probe (satu target x satu metode). */
final class Result {
    final String target;
    final String method;
    int port;
    String verdict = "UNKNOWN";
    double rttMs;
    String fpMd5 = "";
    String fpSha256 = "";
    String sshBanner = "";
    String httpStatus = "";
    String tlsVersion = "";
    String info = "";
    String err;
    int attempts;

    // Detail paket DNS (diisi oleh Probes.slowDns; metode lain kosong/default).
    int dnsRcode = -1;
    int dnsAnswerRrs;
    int dnsMatched;
    int dnsBytes;
    String dnsFlags = "";
    String dnsFirst = "";

    Result(String target, String method, int port) {
        this.target = target;
        this.method = method;
        this.port = port;
    }

    boolean active() {
        return verdict.startsWith("ACTIVE");
    }

    /** Resolver menjawab apa pun (record ADA atau jawab kosong rcode 0). */
    boolean answered() {
        return active() || "EMPTY".equals(verdict);
    }
}
