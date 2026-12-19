package com.allinone.scanner;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** 5 metode: CF-SSH, SNI-SSH, WS, WS-ENH, WS-SSL (port dari all_in_one_scanner.py v2.9). */
final class Probes {

    static final Charset ISO = Charset.forName("ISO-8859-1");
    static final String[] ALL = {"cf_ssh", "sni_ssh", "ws", "ws_enh", "ws_ssl"};
    static final String[] LABELS = {"CF-SSH", "SNI-SSH", "WS", "WS-ENH", "WS-SSL"};

    static int indexOf(String m) {
        for (int i = 0; i < ALL.length; i++) if (ALL[i].equals(m)) return i;
        return -1;
    }

    static String label(String m) {
        int i = indexOf(m);
        return i >= 0 ? LABELS[i] : m;
    }

    private static final SecureRandom RND = new SecureRandom();
    private static final Pattern SSH_RE = Pattern.compile("SSH-[\\d.]+-[^\\r\\n\\x00-\\x1f]+");
    private static final Pattern HTTP_RE =
            Pattern.compile("HTTP/[\\d.]+\\s+\\d{3}[^\\r\\n\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f]*");
    private static final Pattern FP_RE = Pattern.compile("Finger\\s*Print\\s*:\\s*([0-9a-fA-F:]+)");
    private static final String WS_OK = "HTTP/1.1 101 Switching Protocols";
    private static final String CRLF = "\r\n";

    // ------------------------------------------------------------------ entry
    static Result run(String method, String target, Cfg c) {
        try {
            if (method != null && method.startsWith("slowdns")) {
                return slowDns(target, c, method);
            }
            switch (method) {
                case "cf_ssh":
                    return cfSsh(target, c);
                case "sni_ssh":
                    return sniSsh(target, c);
                case "ws":
                    return ws(target, c);
                case "ws_enh":
                    return wsEnh(target, c);
                case "ws_ssl":
                    return wsSsl(target, c);
                default:
                    break;
            }
        } catch (Throwable t) {
            Result r = new Result(target, method, 0);
            r.verdict = "ERROR";
            r.err = t.getClass().getSimpleName();
            return r;
        }
        Result r = new Result(target, method, 0);
        r.verdict = "ERROR";
        r.err = "method";
        return r;
    }

    // ------------------------------------------------------------------ helpers umum
    private static SSLSocketFactory sslFactory;

    private static synchronized SSLSocketFactory ssl() throws Exception {
        if (sslFactory == null) {
            TrustManager[] tm = new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }

                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tm, new SecureRandom());
            sslFactory = ctx.getSocketFactory();
        }
        return sslFactory;
    }

    private static Socket connect(String host, int port, int timeoutMs) throws IOException {
        InetSocketAddress a = new InetSocketAddress(host, port);
        if (a.isUnresolved()) throw new UnknownHostException(host);
        Socket s = new Socket();
        try {
            s.connect(a, timeoutMs);
            s.setTcpNoDelay(true);
            s.setSoTimeout(timeoutMs);
        } catch (IOException e) {
            closeQ(s);
            throw e;
        }
        return s;
    }

    private static Socket tlsWrap(Socket raw, String sni, int port) throws Exception {
        SSLSocket t = (SSLSocket) ssl().createSocket(raw, sni, port, true);
        t.startHandshake();
        return t;
    }

    private static String protocol(Socket s) {
        try {
            if (s instanceof SSLSocket) return ((SSLSocket) s).getSession().getProtocol();
        } catch (Throwable ignore) {
        }
        return "";
    }

    private static void closeQ(Socket s) {
        if (s == null) return;
        try {
            s.close();
        } catch (Throwable ignore) {
        }
    }

    private static void pause(long ms) {
        if (ms <= 0) return;
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static double ms(long t0) {
        return Math.round((System.nanoTime() - t0) / 1e4) / 100.0;
    }

    private static String latin(ByteArrayOutputStream bo) {
        return new String(bo.toByteArray(), ISO);
    }

    private static String join(Iterable<String> it, String sep) {
        StringBuilder sb = new StringBuilder();
        for (String s : it) {
            if (sb.length() > 0) sb.append(sep);
            sb.append(s);
        }
        return sb.toString();
    }

    private static boolean isTimeout(Throwable e) {
        for (int i = 0; e != null && i < 6; i++, e = e.getCause()) {
            if (e instanceof SocketTimeoutException) return true;
        }
        return false;
    }

    /** Isi err + rtt, kembalikan verdict final kalau percobaan habis. */
    private static String fail(Result res, Exception e, long t0, boolean tls) {
        res.rttMs = ms(t0);
        if (isTimeout(e)) {
            res.err = "TIMEOUT";
            return "DEAD";
        }
        String m = String.valueOf(e.getMessage()).toLowerCase();
        if (m.contains("reset")) {
            res.err = "RST";
            return "RETRY";
        }
        if (tls && e instanceof SSLException) {
            res.err = "SSLError";
            return "TLS_FAIL";
        }
        res.err = e.getClass().getSimpleName();
        return "DEAD";
    }

    // ------------------------------------------------------------------ SSH helpers
    private static byte[] u32(int n) {
        return new byte[]{(byte) (n >>> 24), (byte) (n >>> 16), (byte) (n >>> 8), (byte) n};
    }

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] o = new byte[n];
        int k = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, o, k, p.length);
            k += p.length;
        }
        return o;
    }

    private static byte[] sshPacket(byte[] payload) {
        int total = 4 + 1 + payload.length;
        int pad = 8 - (total % 8);
        if (pad < 4) pad += 8;
        int pktLen = 1 + payload.length + pad;
        byte[] r = new byte[pad];
        RND.nextBytes(r);
        return cat(u32(pktLen), new byte[]{(byte) pad}, payload, r);
    }

    private static byte[] nameList(String s) {
        byte[] b = s.getBytes(ISO);
        return cat(u32(b.length), b);
    }

    private static byte[] kexInit() {
        byte[] cookie = new byte[16];
        RND.nextBytes(cookie);
        byte[] p = cat(new byte[]{20}, cookie);
        String[] l = {"curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr",
                "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""};
        for (String s : l) p = cat(p, nameList(s));
        p = cat(p, new byte[]{0}, u32(0));
        return sshPacket(p);
    }

    private static byte[] ecdhInit() {
        byte[] q = new byte[32];
        q[0] = 9;
        return sshPacket(cat(new byte[]{30}, u32(32), q));
    }

    private static byte[] hostKey(byte[] pkt) {
        if (pkt.length < 5) return null;
        int n = ((pkt[1] & 0xff) << 24) | ((pkt[2] & 0xff) << 16) | ((pkt[3] & 0xff) << 8) | (pkt[4] & 0xff);
        int end = Math.min(pkt.length, 5 + Math.max(0, n));
        return Arrays.copyOfRange(pkt, 5, end);
    }

    private static String md5Fp(byte[] blob) throws Exception {
        byte[] d = MessageDigest.getInstance("MD5").digest(blob);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < d.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format("%02x", d[i] & 0xff));
        }
        return sb.toString();
    }

    private static String sha256Fp(byte[] blob) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(blob);
        return Base64.encodeToString(d, Base64.NO_PADDING | Base64.NO_WRAP);
    }

    private static boolean hasBannerLine(ByteArrayOutputStream bo) {
        String s = latin(bo);
        int i = s.indexOf("SSH-2.0-");
        return i >= 0 && s.indexOf('\n', i) >= 0;
    }

    /** Pembaca paket SSH dengan buffer. */
    private static final class Rd {
        private final Socket s;
        private final InputStream in;
        private final int timeoutMs;
        private final boolean perCall;
        private final byte[] tmp = new byte[4096];
        private byte[] buf;
        private int len;
        private long deadline;

        Rd(Socket s, int timeoutMs, byte[] prefix, boolean perCall) throws IOException {
            this.s = s;
            this.in = s.getInputStream();
            this.timeoutMs = timeoutMs;
            this.perCall = perCall;
            this.buf = new byte[Math.max(8192, prefix.length * 2)];
            System.arraycopy(prefix, 0, buf, 0, prefix.length);
            this.len = prefix.length;
            this.deadline = System.currentTimeMillis() + timeoutMs;
        }

        byte[] exact(int n) throws IOException {
            if (perCall) deadline = System.currentTimeMillis() + timeoutMs;
            while (len < n) {
                if (System.currentTimeMillis() > deadline) throw new SocketTimeoutException("timeout");
                s.setSoTimeout(500);
                int r;
                try {
                    r = in.read(tmp);
                } catch (SocketTimeoutException e) {
                    continue;
                }
                if (r < 0) throw new IOException("closed");
                if (len + r > buf.length) buf = Arrays.copyOf(buf, Math.max(buf.length * 2, len + r));
                System.arraycopy(tmp, 0, buf, len, r);
                len += r;
            }
            byte[] out = Arrays.copyOfRange(buf, 0, n);
            System.arraycopy(buf, n, buf, 0, len - n);
            len -= n;
            return out;
        }

        byte[] packet() throws IOException {
            byte[] h = exact(5);
            int pl = ((h[0] & 0xff) << 24) | ((h[1] & 0xff) << 16) | ((h[2] & 0xff) << 8) | (h[3] & 0xff);
            int padLen = h[4] & 0xff;
            if (pl < 2 || pl > 40000) throw new IOException("bad packet");
            byte[] rest = exact(pl - 1);
            int n = rest.length - padLen;
            if (n < 0) throw new IOException("bad padding");
            return Arrays.copyOf(rest, n);
        }
    }

    // ------------------------------------------------------------------ SlowDNS (DNSTT) checker
    private static final class DnsInfo {
        int rcode = -1, qd, an, ns, ar, matched;
        int flags, bytes;
        String first = "";
    }

    private static String dnsFlags(int f) {
        StringBuilder b = new StringBuilder();
        if ((f & 0x8000) != 0) b.append("QR ");
        if ((f & 0x0400) != 0) b.append("AA ");
        if ((f & 0x0200) != 0) b.append("TC ");
        if ((f & 0x0100) != 0) b.append("RD ");
        if ((f & 0x0080) != 0) b.append("RA ");
        if ((f & 0x0020) != 0) b.append("AD ");
        if ((f & 0x0010) != 0) b.append("CD ");
        return b.toString().trim();
    }

    private static int u16(byte[] b, int p) {
        return ((b[p] & 0xff) << 8) | (b[p + 1] & 0xff);
    }

    private static int skipName(byte[] b, int p) {
        while (true) {
            int l = b[p] & 0xff;
            if (l == 0) return p + 1;
            if ((l & 0xC0) == 0xC0) return p + 2;
            p += l + 1;
        }
    }

    /** Query DNS dengan qtype tertentu (RD=1) + EDNS0 (UDP 1232), sama seperti dig. */
    private static byte[] dnsQuery(String domain, int id, int qtype) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(id >> 8);
        o.write(id & 0xff);
        o.write(0x01);
        o.write(0x00);
        o.write(0);
        o.write(1);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(1);
        for (String lab : domain.split("\\.")) {
            if (lab.isEmpty()) continue;
            byte[] b = lab.getBytes(ISO);
            int l = Math.min(63, b.length);
            o.write(l);
            o.write(b, 0, l);
        }
        o.write(0);
        o.write(qtype >> 8);
        o.write(qtype & 0xff);
        o.write(0);
        o.write(1);
        o.write(0);
        o.write(0);
        o.write(41);
        o.write(0x04);
        o.write(0xD0);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        o.write(0);
        return o.toByteArray();
    }

    /** Potongan RDATA yang ringkas untuk log: IP untuk A/AAAA, teks TXT, sisanya printable. */
    private static String preview(byte[] b, int p, int rdlen, int len, int type) {
        int end = Math.min(p + rdlen, len);
        if (type == 1 && end - p == 4) {
            try {
                return InetAddress.getByAddress(Arrays.copyOfRange(b, p, end)).getHostAddress();
            } catch (Exception ignore) {
            }
        }
        if (type == 28 && end - p == 16) {
            try {
                return InetAddress.getByAddress(Arrays.copyOfRange(b, p, end)).getHostAddress();
            } catch (Exception ignore) {
            }
        }
        if (type == 16) {
            StringBuilder sb = new StringBuilder();
            int q = p;
            while (q < end) {
                int l = b[q] & 0xff;
                q++;
                int e = Math.min(q + l, end);
                sb.append(new String(b, q, e - q, ISO));
                q = e;
            }
            String s = sb.toString().trim();
            return s.isEmpty() ? "TXT" : s;
        }
        StringBuilder sb = new StringBuilder();
        for (int q = p; q < end; q++) {
            int ch = b[q] & 0xff;
            if (ch >= 32 && ch < 127) sb.append((char) ch);
            else if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ' ') sb.append(' ');
            if (sb.length() >= 36) break;
        }
        String s = sb.toString().trim();
        return s.isEmpty() ? (rdlen + "B") : s;
    }

    private static DnsInfo parseDns(byte[] b, int len, int id, int wantType) {
        if (len < 12) return null;
        if (u16(b, 0) != id) return null;
        int flags = u16(b, 2);
        if ((flags & 0x8000) == 0) return null;
        DnsInfo d = new DnsInfo();
        d.flags = flags;
        d.bytes = len;
        d.rcode = flags & 0xF;
        d.qd = u16(b, 4);
        d.an = u16(b, 6);
        d.ns = u16(b, 8);
        d.ar = u16(b, 10);
        try {
            int p = 12;
            for (int i = 0; i < d.qd; i++) p = skipName(b, p) + 4;
            for (int i = 0; i < d.an; i++) {
                p = skipName(b, p);
                int type = u16(b, p);
                int rdlen = u16(b, p + 8);
                int rdata = p + 10;
                if (wantType == 255 || type == wantType) {
                    d.matched++;
                    if (d.first.isEmpty()) d.first = preview(b, rdata, rdlen, len, type);
                }
                p = rdata + rdlen;
            }
        } catch (RuntimeException ignore) {
            // paket terpotong: pakai bagian yang sempat terbaca
        }
        return d;
    }

    private static Result slowDns(String resolver, Cfg c, String method) {
        String qlabel = method != null && method.startsWith("slowdns_")
                ? method.substring("slowdns_".length()) : "TXT";
        int qtype = Qtypes.code(qlabel);
        Result res = new Result(resolver, method, c.i("dns_port"));
        if (qtype < 0) {
            res.verdict = "UNKNOWN_QTYPE";
            res.info = qlabel + " tidak ada di katalog";
            return res;
        }
        int to = (int) Math.max(500, c.d("dns_timeout") * 1000);
        int retry = Math.max(1, c.i("retry"));
        long delay = c.delayMs();
        String domain = c.s("dns_domain");

        for (int attempt = 1; attempt <= retry; attempt++) {
            res.attempts = attempt;
            long t0 = System.nanoTime();
            DatagramSocket ds = null;
            try {
                InetAddress addr = InetAddress.getByName(resolver);
                int id = RND.nextInt(65536);
                byte[] q = dnsQuery(domain, id, qtype);
                ds = new DatagramSocket();
                ds.send(new DatagramPacket(q, q.length, addr, res.port));
                byte[] buf = new byte[4096];
                long deadline = System.currentTimeMillis() + to;
                DnsInfo info = null;
                while (info == null) {
                    long left = deadline - System.currentTimeMillis();
                    if (left <= 0) throw new SocketTimeoutException("dns timeout");
                    ds.setSoTimeout((int) left);
                    DatagramPacket in = new DatagramPacket(buf, buf.length);
                    ds.receive(in);
                    info = parseDns(buf, in.getLength(), id, qtype);
                }
                res.rttMs = ms(t0);
                res.dnsRcode = info.rcode;
                res.dnsAnswerRrs = info.an;
                res.dnsMatched = info.matched;
                res.dnsBytes = info.bytes;
                res.dnsFlags = dnsFlags(info.flags);
                res.dnsFirst = info.first;
                if (info.rcode == 0 && info.matched > 0) {
                    res.verdict = "ACTIVE";
                    res.info = qlabel + " " + info.matched + " record"
                            + (info.first.isEmpty() ? "" : ": " + info.first)
                            + " · " + info.an + " RR · " + info.bytes + "B";
                    if (res.info.length() > 90) res.info = res.info.substring(0, 90);
                } else if (info.rcode == 0) {
                    // Resolver menjawab (jalur DNS lewat), tapi tidak ada record tipe ini.
                    // Ini BUKAN gagal: qtype tetap terhitung dicek dan tetap dicatat latensinya.
                    res.verdict = "EMPTY";
                    res.info = qlabel + " NOERROR 0 record · " + info.an
                            + " RR di jawaban · paket " + info.bytes + "B";
                } else if (info.rcode == 1) {
                    res.verdict = "FORMERR";
                } else if (info.rcode == 4) {
                    res.verdict = "NOTIMP";
                } else if (info.rcode == 5) {
                    res.verdict = "REFUSED";
                } else if (info.rcode == 2) {
                    res.verdict = "SERVFAIL";
                } else if (info.rcode == 3) {
                    res.verdict = "NXDOMAIN";
                } else {
                    res.verdict = "RCODE_" + info.rcode;
                }
                // Hasil deterministik: jangan ulang. Hanya error transport (timeout/RST) yang retry.
                if (!res.verdict.equals("DEAD") && !res.verdict.equals("RETRY")) break;
            } catch (Exception e) {
                String v = fail(res, e, t0, false);
                if (attempt < retry) {
                    pause(delay);
                    continue;
                }
                res.verdict = v;
            } finally {
                if (ds != null) ds.close();
            }
        }
        return res;
    }

    // ------------------------------------------------------------------ METODE 1: CF-SSH
    private static Result cfSsh(String target, Cfg c) {
        Result res = new Result(target, "cf_ssh", c.i("port"));
        int to = c.timeoutMs();
        int retry = Math.max(1, c.i("retry"));
        long delay = c.delayMs();
        byte[] payload = ("GET / HTTP/1.1" + CRLF + "Host: " + c.s("host_header") + CRLF
                + "User-Agent: " + c.s("user_agent") + CRLF
                + "Connection: Upgrade" + CRLF + "Upgrade: websocket" + CRLF + CRLF).getBytes(ISO);
        byte[] banner = (c.s("client_banner") + CRLF).getBytes(ISO);

        for (int attempt = 1; attempt <= retry; attempt++) {
            res.attempts = attempt;
            long t0 = System.nanoTime();
            Socket sock = null;
            try {
                sock = connect(target, res.port, to);
                OutputStream out = sock.getOutputStream();
                InputStream in = sock.getInputStream();
                out.write(payload);
                out.flush();

                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] tmp = new byte[4096];
                long deadline = System.currentTimeMillis() + to;
                sock.setSoTimeout(500);
                while (System.currentTimeMillis() < deadline) {
                    int r;
                    try {
                        r = in.read(tmp);
                    } catch (SocketTimeoutException e) {
                        if (hasBannerLine(bo)) break;
                        continue;
                    }
                    if (r < 0) break;
                    bo.write(tmp, 0, r);
                    if (hasBannerLine(bo) || bo.size() > 65536) break;
                }

                byte[] all = bo.toByteArray();
                String txt = new String(all, ISO);
                int idx = txt.indexOf("SSH-2.0-");
                if (idx < 0) {
                    res.verdict = "NO_SSH_BANNER";
                    res.rttMs = ms(t0);
                    if (attempt < retry) {
                        pause(delay);
                        continue;
                    }
                    return res;
                }
                int nl = txt.indexOf('\n', idx);
                if (nl < 0) {
                    res.verdict = "BANNER_INCOMPLETE";
                    res.rttMs = ms(t0);
                    if (attempt < retry) {
                        pause(delay);
                        continue;
                    }
                    return res;
                }
                res.sshBanner = txt.substring(idx, nl + 1).trim();
                byte[] sisa = Arrays.copyOfRange(all, nl + 1, all.length);
                out.write(banner);
                out.flush();

                Rd rd = new Rd(sock, to, sisa, false);
                byte[] hk = null;
                long t1 = System.currentTimeMillis();
                boolean sent = false;
                while (System.currentTimeMillis() - t1 < to) {
                    byte[] pkt = rd.packet();
                    if (pkt.length == 0) continue;
                    int mt = pkt[0] & 0xff;
                    if (mt == 20 && !sent) {
                        out.write(kexInit());
                        out.write(ecdhInit());
                        out.flush();
                        sent = true;
                    } else if (mt == 31) {
                        hk = hostKey(pkt);
                        break;
                    } else if (mt == 1) {
                        throw new IOException("SSH DISCONNECT");
                    }
                }

                if (hk != null) {
                    res.fpMd5 = md5Fp(hk);
                    res.fpSha256 = sha256Fp(hk);
                    res.verdict = "ACTIVE";
                } else {
                    res.verdict = "SSH_NO_FP";
                }
                res.rttMs = ms(t0);
                if (res.verdict.equals("ACTIVE")) break;
            } catch (Exception e) {
                String v = fail(res, e, t0, false);
                if (attempt < retry) {
                    pause(delay);
                    continue;
                }
                res.verdict = v;
            } finally {
                closeQ(sock);
            }
        }
        return res;
    }

    // ------------------------------------------------------------------ METODE 2: SNI-SSH
    private static Result sniSsh(String target, Cfg c) {
        Result res = new Result(target, "sni_ssh", c.i("port_ssl"));
        int to = c.timeoutMs();
        int retry = Math.max(1, c.i("retry"));
        long delay = c.delayMs();
        String bridge = c.s("bridge_host");

        for (int attempt = 1; attempt <= retry; attempt++) {
            res.attempts = attempt;
            long t0 = System.nanoTime();
            Socket sock = null;
            try {
                Socket raw = connect(bridge, res.port, to);
                sock = raw;
                sock = tlsWrap(raw, target, res.port);
                res.tlsVersion = protocol(sock);
                OutputStream out = sock.getOutputStream();
                out.write(("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13" + CRLF).getBytes(ISO));
                out.flush();

                Rd rd = new Rd(sock, to, new byte[0], true);
                ByteArrayOutputStream bn = new ByteArrayOutputStream();
                while (true) {
                    byte[] b = rd.exact(1);
                    bn.write(b[0]);
                    if (b[0] == '\n' || bn.size() > 512) break;
                }
                res.sshBanner = new String(bn.toByteArray(), ISO).trim();

                byte[] srv = rd.packet();
                if (srv.length > 0 && (srv[0] & 0xff) != 20) throw new IOException("bukan KEXINIT");

                out.write(kexInit());
                out.write(ecdhInit());
                out.flush();

                byte[] hk = null;
                long t1 = System.currentTimeMillis();
                while (System.currentTimeMillis() - t1 < to) {
                    byte[] pkt = rd.packet();
                    if (pkt.length == 0) continue;
                    int mt = pkt[0] & 0xff;
                    if (mt == 31) {
                        hk = hostKey(pkt);
                        break;
                    }
                    if (mt == 1) throw new IOException("SSH DISCONNECT");
                }

                if (hk != null) {
                    res.fpMd5 = md5Fp(hk);
                    res.fpSha256 = sha256Fp(hk);
                    res.verdict = "ACTIVE";
                } else if (res.sshBanner.startsWith("SSH-")) {
                    res.verdict = "SSH_NO_FP";
                } else {
                    res.verdict = "SUSPECT";
                }
                res.rttMs = ms(t0);
                if (res.verdict.equals("ACTIVE") || res.verdict.equals("SSH_NO_FP")) break;
            } catch (Exception e) {
                String v = fail(res, e, t0, true);
                if (attempt < retry) {
                    pause(delay);
                    continue;
                }
                res.verdict = v;
            } finally {
                closeQ(sock);
            }
        }
        return res;
    }

    // ------------------------------------------------------------------ METODE 3/4/5: WS*
    private static Result ws(String target, Cfg c) {
        String bridge = c.s("bridge_host");
        String uaFull = c.s("ws_ua_prefix") + c.s("user_agent");
        String payload = "GET /cdn-cgi/trace HTTP/1.1" + CRLF + "Host: " + bridge + CRLF + CRLF
                + "GET-RAY / HTTP/1.1" + CRLF + "Host: " + bridge + CRLF
                + "Connection: Upgrade" + CRLF + "User-Agent: " + uaFull + CRLF
                + "Upgrade: websocket" + CRLF + CRLF;
        return wsLike("ws", target, c, false, payload, null, false);
    }

    private static Result wsEnh(String target, Cfg c) {
        String bridge = c.s("bridge_host");
        String payload = "GET / HTTP/1.1" + CRLF + "Host: " + target + CRLF + CRLF
                + "PATCH / HTTP/1.1" + CRLF + "Host: " + bridge + CRLF
                + "Upgrade: websocket" + CRLF + CRLF
                + "HTTP/ 69" + CRLF + CRLF;
        return wsLike("ws_enh", target, c, false, payload, null, true);
    }

    private static Result wsSsl(String target, Cfg c) {
        String bridge = c.s("bridge_host");
        String payload = "GET / HTTP/1.0" + CRLF + "Host: " + bridge + CRLF
                + "Connection: Upgrade" + CRLF + "Upgrade: websocket" + CRLF
                + "User-Agent: " + c.s("user_agent") + CRLF + CRLF;
        String sni = c.s("sni");
        if (sni.isEmpty()) sni = target;
        return wsLike("ws_ssl", target, c, true, payload, sni, false);
    }

    private static String verdict(String text, Iterable<String> statuses) {
        if (text.contains(WS_OK)) return "ACTIVE";
        if (text.trim().isEmpty()) return "DEAD";
        if (text.contains("123.xl.co.id") || text.contains("min_balance")) return "NO_QUOTA";
        boolean h101 = false, h200 = false, h30x = false, h403 = false;
        for (String s : statuses) {
            if (s.contains("101")) h101 = true;
            if (s.contains("200")) h200 = true;
            if (s.contains("301") || s.contains("302")) h30x = true;
            if (s.contains("403")) h403 = true;
        }
        if (h101) return "ACTIVE_101";
        if (h200) return "PARTIAL";
        if (h30x) return "REDIRECT";
        if (h403) return "FORBIDDEN";
        return "SUSPECT";
    }

    private static Result wsLike(String method, String target, Cfg c, boolean useTls,
                                 String payloadStr, String sni, boolean parseFp) {
        Result res = new Result(target, method, useTls ? c.i("port_ssl") : c.i("port"));
        int to = c.timeoutMs();
        int retry = Math.max(1, c.i("retry"));
        long delay = c.delayMs();
        byte[] payload = payloadStr.getBytes(ISO);

        for (int attempt = 1; attempt <= retry; attempt++) {
            res.attempts = attempt;
            long t0 = System.nanoTime();
            Socket sock = null;
            try {
                Socket raw = connect(target, res.port, to);
                sock = raw;
                if (useTls) {
                    sock = tlsWrap(raw, sni, res.port);
                    res.tlsVersion = protocol(sock);
                }
                OutputStream out = sock.getOutputStream();
                InputStream in = sock.getInputStream();
                out.write(payload);
                out.flush();

                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] tmp = new byte[4096];
                long hard = System.currentTimeMillis() + to;
                long last = System.currentTimeMillis();
                while (System.currentTimeMillis() < hard) {
                    int r;
                    try {
                        sock.setSoTimeout(400);
                        r = in.read(tmp);
                    } catch (SocketTimeoutException e) {
                        String cur = latin(bo);
                        long idle = System.currentTimeMillis() - last;
                        if (cur.contains(WS_OK)) {
                            if (idle > 600) break;
                        } else if (cur.contains("SSH-") && idle > 800) {
                            break;
                        }
                        continue;
                    } catch (IOException e) {
                        break;
                    }
                    if (r < 0) break;
                    bo.write(tmp, 0, r);
                    last = System.currentTimeMillis();
                    String cur = latin(bo);
                    if (cur.contains(WS_OK) && cur.contains("SSH-")) {
                        try {
                            sock.setSoTimeout(300);
                            int m = in.read(tmp);
                            if (m > 0) bo.write(tmp, 0, m);
                        } catch (Exception ignore) {
                        }
                        break;
                    }
                    if (bo.size() > 262144) break;
                }
                try {
                    sock.shutdownOutput();
                } catch (Throwable ignore) {
                }

                String text = new String(bo.toByteArray(), ISO);
                LinkedHashSet<String> st = new LinkedHashSet<>();
                Matcher hm = HTTP_RE.matcher(text);
                while (hm.find()) st.add(hm.group().trim());
                res.httpStatus = join(st, " \u2192 ");
                Matcher sm = SSH_RE.matcher(text);
                if (sm.find()) res.sshBanner = sm.group().trim();
                if (parseFp) {
                    Matcher fm = FP_RE.matcher(text);
                    if (fm.find()) res.fpMd5 = fm.group(1).trim();
                }
                res.verdict = verdict(text, st);
                res.rttMs = ms(t0);
                if (res.verdict.equals("ACTIVE") || res.verdict.equals("ACTIVE_101")) break;
            } catch (Exception e) {
                String v = fail(res, e, t0, useTls);
                if (attempt < retry) {
                    pause(delay);
                    continue;
                }
                res.verdict = v;
            } finally {
                closeQ(sock);
            }
        }
        return res;
    }
}
