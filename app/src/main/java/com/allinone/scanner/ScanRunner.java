package com.allinone.scanner;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReferenceArray;

/** Menjalankan semua probe (target x metode) secara paralel. Callback selalu di main thread. */
final class ScanRunner {

    interface Listener {
        void onActive(Result r);

        /** Resolver menjawab NOERROR tetapi tidak punya record tipe ini (jawab kosong). */
        void onAnswer(Result r);

        void onProgress(int done, int total, int active, int answered, double elapsedSec);

        void onFinish(List<Result> results, boolean cancelled, double elapsedSec);
    }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicInteger gen = new AtomicInteger();
    private volatile AtomicReferenceArray<Result> current;
    private volatile Listener currentListener;
    private volatile long startedAt;

    /** Saran threads: {dasar, batas} (sama dengan script Python). */
    static int[] suggest(int totalProbes) {
        if (totalProbes <= 100) return new int[]{50, 100};
        if (totalProbes <= 500) return new int[]{150, 300};
        if (totalProbes <= 2000) return new int[]{300, 500};
        return new int[]{500, 1000};
    }

    void start(List<String> targets, List<String> methods, final Cfg cfg, final Listener l) {
        final int myGen = gen.incrementAndGet();
        final int n = targets.size() * methods.size();
        final String[] tT = new String[n];
        final String[] tM = new String[n];
        int k = 0;
        for (String t : targets) {
            for (String m : methods) {
                tT[k] = t;
                tM[k] = m;
                k++;
            }
        }
        final AtomicReferenceArray<Result> res = new AtomicReferenceArray<>(n);
        current = res;
        currentListener = l;
        final AtomicInteger next = new AtomicInteger();
        final AtomicInteger done = new AtomicInteger();
        final AtomicInteger act = new AtomicInteger();
        final AtomicInteger answered = new AtomicInteger();
        final long t0 = SystemClock.elapsedRealtime();
        startedAt = t0;
        final long[] lastPost = {0};

        int nth = Math.max(1, Math.min(Math.min(cfg.i("threads"), 1000), n));
        final Thread[] ths = new Thread[nth];
        for (int i = 0; i < nth; i++) {
            ths[i] = new Thread(new Runnable() {
                @Override
                public void run() {
                    while (gen.get() == myGen) {
                        int idx = next.getAndIncrement();
                        if (idx >= n) break;
                        final Result r = Probes.run(tM[idx], tT[idx], cfg);
                        if (gen.get() != myGen) break;
                        res.set(idx, r);
                        final int d = done.incrementAndGet();
                        if (r.active()) {
                            act.incrementAndGet();
                            ui.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (gen.get() == myGen) l.onActive(r);
                                }
                            });
                        }
                        if (r.answered()) {
                            answered.incrementAndGet();
                            if (!r.active()) {
                                ui.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        if (gen.get() == myGen) l.onAnswer(r);
                                    }
                                });
                            }
                        }
                        long now = SystemClock.elapsedRealtime();
                        boolean post;
                        synchronized (lastPost) {
                            post = now - lastPost[0] > 150;
                            if (post) lastPost[0] = now;
                        }
                        if (post) {
                            final int a = act.get();
                            final int ans = answered.get();
                            final double el = (now - t0) / 1000.0;
                            ui.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (gen.get() == myGen) l.onProgress(d, n, a, ans, el);
                                }
                            });
                        }
                    }
                }
            }, "probe-" + i);
            ths[i].setDaemon(true);
        }

        Thread coord = new Thread(new Runnable() {
            @Override
            public void run() {
                for (Thread t : ths) {
                    try {
                        t.join();
                    } catch (InterruptedException ignore) {
                    }
                }
                if (gen.get() != myGen) return;
                final List<Result> list = collect(res);
                final double el = (SystemClock.elapsedRealtime() - t0) / 1000.0;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        if (gen.get() == myGen) {
                            gen.incrementAndGet();
                            l.onFinish(list, false, el);
                        }
                    }
                });
            }
        }, "probe-coord");
        coord.setDaemon(true);

        if (n == 0) {
            ui.post(new Runnable() {
                @Override
                public void run() {
                    if (gen.get() == myGen) l.onFinish(new ArrayList<Result>(), false, 0);
                }
            });
            return;
        }
        for (Thread t : ths) t.start();
        coord.start();
    }

    /** Hentikan: UI langsung selesai dengan hasil sementara, probe yang berjalan diabaikan. */
    void cancel() {
        AtomicReferenceArray<Result> res = current;
        Listener l = currentListener;
        gen.incrementAndGet();
        if (res != null && l != null) {
            final List<Result> list = collect(res);
            final double el = (SystemClock.elapsedRealtime() - startedAt) / 1000.0;
            final Listener fl = l;
            ui.post(new Runnable() {
                @Override
                public void run() {
                    fl.onFinish(list, true, el);
                }
            });
        }
        current = null;
        currentListener = null;
    }

    /** Hentikan tanpa callback (dipakai saat Activity dihancurkan). */
    void shutdown() {
        gen.incrementAndGet();
        current = null;
        currentListener = null;
    }

    private static List<Result> collect(AtomicReferenceArray<Result> res) {
        List<Result> out = new ArrayList<>();
        for (int i = 0; i < res.length(); i++) {
            Result r = res.get(i);
            if (r != null) out.add(r);
        }
        return out;
    }
}
