package com.allinone.scanner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

public class MainActivity extends Activity {

    static final int BG = 0xFF0B1220, CARD = 0xFF121B2E, LINE = 0xFF22304A, TXT = 0xFFE5E7EB,
            MUTED = 0xFF94A3B8, ACC = 0xFF22D3EE, GRN = 0xFF22C55E, RED = 0xFFEF4444, DARK = 0xFF06222B;
    static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT, WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;
    static final int REQ_OPEN = 11, REQ_SAVE = 12;
    static final int GOLD = 0xFFFBBF24, VIOLET = 0xFFA78BFA, ORANGE = 0xFFFB923C, PINK = 0xFFF472B6, LIME = 0xFF4ADE80;
    static final int[] MCOL = {0xFF22D3EE, 0xFFA78BFA, 0xFF4ADE80, 0xFFFB923C, 0xFFF472B6};
    static final int[] PAL = {0xFF22D3EE, 0xFFA78BFA, 0xFF4ADE80, 0xFFFB923C, 0xFFF472B6, 0xFFFBBF24};
    static final int[] TABCOL = {0xFF22D3EE, 0xFFA78BFA, 0xFF4ADE80, 0xFFFB923C};
    static final int TAB_SCAN = 0, TAB_DNS = 1, TAB_RES = 2, TAB_SET = 3;
    static final String DNS_START = "\u25B6  CEK SLOWDNS";
    static final String START_TXT = "\u25B6  MULAI SCAN", STOP_TXT = "\u25A0  STOP";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ScanRunner runner = new ScanRunner();
    private final ScanRunner dnsRunner = new ScanRunner();

    private SharedPreferences cfgPrefs, statePrefs;
    private boolean scanning;
    private int curTab = -1;

    private final View[] tabs = new View[4];
    private final TextView[] tabBtns = new TextView[4];

    // tab Scan
    private TextView tvCfgInfo, tvCount, tvStatus, tvLog;
    private EditText etTargets;
    private CheckBox[] cbMethods;
    private Button btnStart;
    private ProgressBar pb;
    private final ArrayDeque<CharSequence> logLines = new ArrayDeque<>();
    private boolean logPosted;

    // tab Hasil
    private TextView tvResult;
    private String lastSummary = "", lastTargets = "", lastCsv = "";
    private String pendingSave;

    // tab Setting
    private EditText[] etSet;

    // tab DNS (SlowDNS checker)
    private EditText etDns;
    private TextView tvDnsInfo, tvDnsCount, tvDnsStatus, tvDnsLog, tvDnsResult;
    private Button btnDns;
    private ProgressBar pbDns;
    private boolean dnsScanning, dnsLogPosted;
    private final ArrayDeque<CharSequence> dnsLogLines = new ArrayDeque<>();
    private final List<Result> lastDnsResults = new ArrayList<>();
    private String lastDnsSummary = "", lastDnsActive = "";
    private Button btnQtypes, btnDnsInfo;
    private boolean[] qChecked;
    private EditText openDest;

    // ================================================================== lifecycle
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        cfgPrefs = getSharedPreferences("cfg", MODE_PRIVATE);
        statePrefs = getSharedPreferences("state", MODE_PRIVATE);
        migrateCfg();
        lastSummary = statePrefs.getString("last_summary", "");
        lastTargets = statePrefs.getString("last_targets", "");
        lastCsv = statePrefs.getString("last_csv", "");
        lastDnsSummary = statePrefs.getString("dns_last_summary", "");
        lastDnsActive = statePrefs.getString("dns_last_active", "");

        setContentView(buildUi());

        etTargets.setText(statePrefs.getString("targets", ""));
        for (int i = 0; i < cbMethods.length; i++) {
            cbMethods[i].setChecked(statePrefs.getBoolean("m_" + Probes.ALL[i], true));
        }
        refreshCfgInfo();
        refreshCount();
        etDns.setText(statePrefs.getString("dns_targets", ""));
        initQtypes();
        refreshQtypesUi();
        refreshDnsCount();
        refreshDnsResult();
        refreshResult();
        selectTab(TAB_SCAN);
    }

    @Override
    protected void onPause() {
        super.onPause();
        saveSettings(false);
        saveState();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (isFinishing()) {
            runner.shutdown();
            dnsRunner.shutdown();
        }
    }

    @Override
    public void onBackPressed() {
        if (curTab != 0) {
            selectTab(0);
        } else if (scanning || dnsScanning) {
            moveTaskToBack(true);
        } else {
            super.onBackPressed();
        }
    }

    // ================================================================== UI builder
    private View buildUi() {
        LinearLayout root = col();
        root.setBackgroundColor(BG);

        LinearLayout head = row();
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(14), dp(12), dp(14), dp(10));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_logo_fg);
        logo.setBackground(rect(0xFF0F1B33, 12, LINE));
        head.addView(logo, new LinearLayout.LayoutParams(dp(46), dp(46)));
        LinearLayout ht = col();
        ht.setPadding(dp(12), 0, 0, 0);
        TextView title = tv("", 18, TXT, true);
        SpannableStringBuilder tsb = new SpannableStringBuilder();
        addSp(tsb, "AIO ", ACC, true);
        addSp(tsb, "Bug ", LIME, true);
        addSp(tsb, "Scanner", PINK, true);
        title.setText(tsb);
        ht.addView(title);
        TextView sub = tv("", 11, MUTED, false);
        SpannableStringBuilder ssb = new SpannableStringBuilder();
        for (int i = 0; i < Probes.LABELS.length; i++) {
            if (i > 0) addSp(ssb, " \u00B7 ", MUTED, false);
            addSp(ssb, Probes.LABELS[i], MCOL[i], true);
        }
        sub.setText(ssb);
        ht.addView(sub);
        head.addView(ht);
        root.addView(head, new LinearLayout.LayoutParams(MATCH, WRAP));

        View div = new View(this);
        div.setBackgroundColor(LINE);
        root.addView(div, new LinearLayout.LayoutParams(MATCH, dp(1)));

        FrameLayout content = new FrameLayout(this);
        tabs[0] = scrollOf(buildScanTab());
        tabs[1] = scrollOf(buildDnsTab());
        tabs[2] = scrollOf(buildResultTab());
        tabs[3] = scrollOf(buildSettingTab());
        for (View t : tabs) content.addView(t, new FrameLayout.LayoutParams(MATCH, MATCH));
        root.addView(content, new LinearLayout.LayoutParams(MATCH, 0, 1f));

        LinearLayout bar = row();
        bar.setBackgroundColor(CARD);
        String[] names = {"\uD83D\uDD0D SCAN", "\uD83D\uDCE1 DNS", "\u2705 HASIL", "\u2699 SETTING"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            TextView t = tv(names[i], 12, MUTED, true);
            t.setGravity(Gravity.CENTER);
            t.setPadding(0, dp(14), 0, dp(14));
            t.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    selectTab(idx);
                }
            });
            tabBtns[i] = t;
            bar.addView(t, new LinearLayout.LayoutParams(0, WRAP, 1f));
        }
        root.addView(bar, new LinearLayout.LayoutParams(MATCH, WRAP));
        return root;
    }

    private View buildScanTab() {
        LinearLayout s = col();
        s.setPadding(dp(14), dp(12), dp(14), dp(24));

        tvCfgInfo = tv("", 12, MUTED, false);
        s.addView(tvCfgInfo);

        s.addView(section("TARGET", ACC));
        etTargets = new EditText(this);
        styleEdit(etTargets, true);
        etTargets.setHint("satu domain / IP per baris\n# baris komentar diabaikan");
        etTargets.setMinLines(5);
        etTargets.setMaxLines(10);
        etTargets.setGravity(Gravity.TOP | Gravity.START);
        etTargets.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_URI);
        etTargets.addTextChangedListener(new Watcher() {
            @Override
            public void afterTextChanged(Editable e) {
                scheduleCount();
            }
        });
        s.addView(etTargets, new LinearLayout.LayoutParams(MATCH, WRAP));

        LinearLayout r1 = row();
        r1.addView(btn("Muat file", CARD, ACC, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pickFile(etTargets);
            }
        }), lpw(6));
        r1.addView(btn("Tempel", CARD, VIOLET, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pasteInto(etTargets);
            }
        }), lpw(6));
        r1.addView(btn("Hapus", CARD, RED, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                etTargets.setText("");
            }
        }), lpw(0));
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(MATCH, WRAP);
        p1.topMargin = dp(8);
        s.addView(r1, p1);

        s.addView(section("METODE", VIOLET));
        String[] desc = {"fingerprint SSH via host CF", "TLS ke bridge, SNI = target",
                "payload WebSocket (HTTP 101)", "payload WS ditingkatkan", "WebSocket lewat TLS"};
        cbMethods = new CheckBox[Probes.ALL.length];
        for (int i = 0; i < cbMethods.length; i++) {
            CheckBox cb = new CheckBox(this);
            SpannableStringBuilder csb = new SpannableStringBuilder();
            addSp(csb, Probes.LABELS[i], MCOL[i], true);
            addSp(csb, "  \u2013  " + desc[i], MUTED, false);
            cb.setText(csb);
            cb.setTextColor(TXT);
            cb.setTextSize(13);
            cb.setButtonTintList(ColorStateList.valueOf(MCOL[i]));
            cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton v, boolean checked) {
                    scheduleCount();
                }
            });
            cbMethods[i] = cb;
            s.addView(cb, new LinearLayout.LayoutParams(MATCH, WRAP));
        }

        tvCount = tv("", 12, GOLD, false);
        tvCount.setPadding(0, dp(8), 0, dp(10));
        s.addView(tvCount);

        btnStart = btn(START_TXT, GRN, DARK, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleScan();
            }
        });
        btnStart.setBackground(grad(GRN, ACC));
        btnStart.setTextSize(15);
        btnStart.setTypeface(Typeface.DEFAULT_BOLD);
        btnStart.setPadding(dp(10), dp(14), dp(10), dp(14));
        s.addView(btnStart, new LinearLayout.LayoutParams(MATCH, WRAP));

        pb = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        pb.setProgressTintList(ColorStateList.valueOf(ACC));
        pb.setProgressBackgroundTintList(ColorStateList.valueOf(LINE));
        LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(MATCH, dp(8));
        pp.topMargin = dp(14);
        s.addView(pb, pp);

        tvStatus = tv("Siap.", 12, TXT, false);
        tvStatus.setPadding(0, dp(8), 0, dp(4));
        s.addView(tvStatus);

        tvLog = tv("", 11, TXT, false);
        tvLog.setTypeface(Typeface.MONOSPACE);
        s.addView(tvLog);
        return s;
    }

    private View buildResultTab() {
        LinearLayout s = col();
        s.setPadding(dp(14), dp(12), dp(14), dp(24));
        s.addView(section("HASIL ACTIVE (domain digabung per grup metode)", LIME));

        LinearLayout r1 = row();
        r1.addView(btn("Salin domain", CARD, ACC, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copy(lastTargets, "Daftar domain disalin");
            }
        }), lpw(6));
        r1.addView(btn("Salin ringkas", CARD, VIOLET, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copy(lastSummary, "Ringkasan disalin");
            }
        }), lpw(6));
        r1.addView(btn("Bagikan", CARD, ORANGE, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                share();
            }
        }), lpw(0));
        s.addView(r1, new LinearLayout.LayoutParams(MATCH, WRAP));

        LinearLayout r2 = row();
        r2.addView(btn("Simpan TXT", CARD, LIME, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveFile("aio_active_", "txt", "text/plain", lastSummary);
            }
        }), lpw(6));
        r2.addView(btn("Simpan CSV (lengkap)", CARD, GOLD, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveFile("aio_active_", "csv", "text/csv", lastCsv);
            }
        }), lpw(0));
        LinearLayout.LayoutParams p2 = new LinearLayout.LayoutParams(MATCH, WRAP);
        p2.topMargin = dp(8);
        s.addView(r2, p2);

        Button delRes = btn("\uD83D\uDDD1  Hapus hasil", CARD, RED, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmClear(lastSummary.isEmpty(), new Runnable() {
                    @Override
                    public void run() {
                        clearResults();
                    }
                });
            }
        });
        LinearLayout.LayoutParams pdel = new LinearLayout.LayoutParams(MATCH, WRAP);
        pdel.topMargin = dp(8);
        s.addView(delRes, pdel);

        tvResult = tv("", 12, TXT, false);
        tvResult.setTypeface(Typeface.MONOSPACE);
        tvResult.setTextIsSelectable(true);
        tvResult.setPadding(0, dp(14), 0, 0);
        s.addView(tvResult);
        return s;
    }

    private View buildSettingTab() {
        LinearLayout s = col();
        s.setPadding(dp(14), dp(12), dp(14), dp(24));
        s.addView(tv("Setting disimpan permanen sampai kamu ubah lagi.", 12, MUTED, false));

        etSet = new EditText[Cfg.FIELDS.length];
        for (int i = 0; i < Cfg.FIELDS.length; i++) {
            String[] f = Cfg.FIELDS[i];
            TextView lab = tv(f[1], 13, PAL[i % PAL.length], true);
            lab.setPadding(0, dp(14), 0, dp(2));
            s.addView(lab);
            TextView hint = tv(f[4], 11, MUTED, false);
            hint.setPadding(0, 0, 0, dp(4));
            s.addView(hint);

            EditText e = new EditText(this);
            styleEdit(e, false);
            int type = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
            if (f[3].equals("n")) type = InputType.TYPE_CLASS_NUMBER;
            if (f[3].equals("d")) type = InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL;
            e.setInputType(type);
            e.setText(cfgPrefs.getString(f[0], f[2]));
            etSet[i] = e;
            s.addView(e, new LinearLayout.LayoutParams(MATCH, WRAP));
        }

        LinearLayout r = row();
        r.addView(btn("Simpan", GRN, DARK, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveSettings(true);
            }
        }), lpw(6));
        r.addView(btn("Reset default", CARD, ORANGE, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                for (int i = 0; i < Cfg.FIELDS.length; i++) etSet[i].setText(Cfg.FIELDS[i][2]);
                saveSettings(true);
            }
        }), lpw(0));
        LinearLayout.LayoutParams pr = new LinearLayout.LayoutParams(MATCH, WRAP);
        pr.topMargin = dp(20);
        s.addView(r, pr);
        return s;
    }

    // ================================================================== tab & helper UI
    private void selectTab(int i) {
        if (curTab == TAB_SET && i != TAB_SET) saveSettings(false);
        curTab = i;
        for (int k = 0; k < 4; k++) {
            tabs[k].setVisibility(k == i ? View.VISIBLE : View.GONE);
            tabBtns[k].setTextColor(k == i ? TABCOL[k] : MUTED);
            tabBtns[k].setBackgroundColor(k == i ? BG : CARD);
        }
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private LinearLayout col() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        return l;
    }

    private LinearLayout.LayoutParams lpw(int marginEndDp) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, WRAP, 1f);
        p.setMargins(0, 0, dp(marginEndDp), 0);
        return p;
    }

    private ScrollView scrollOf(View v) {
        ScrollView sv = new ScrollView(this);
        sv.setVerticalScrollBarEnabled(false);
        sv.addView(v, new ViewGroup.LayoutParams(MATCH, WRAP));
        return sv;
    }

    private TextView tv(String s, float sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private TextView section(String s) {
        return section(s, ACC);
    }

    private TextView section(String s, int color) {
        TextView t = tv(s, 12, color, true);
        t.setLetterSpacing(0.1f);
        t.setPadding(0, dp(16), 0, dp(6));
        return t;
    }

    private GradientDrawable rect(int fill, int radiusDp, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radiusDp));
        g.setStroke(dp(1), stroke);
        return g;
    }

    private Button btn(String s, int bg, int fg, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextColor(fg);
        b.setTextSize(13);
        b.setStateListAnimator(null);
        b.setBackground(rect(bg, 10, bg == CARD ? fg : bg));
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(10), dp(10), dp(10), dp(10));
        b.setOnClickListener(l);
        return b;
    }

    private void styleEdit(EditText e, boolean mono) {
        e.setTextColor(TXT);
        e.setHintTextColor(0xFF5B6B85);
        e.setTextSize(13);
        e.setBackground(rect(CARD, 10, LINE));
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        if (mono) e.setTypeface(Typeface.MONOSPACE);
    }

    private abstract static class Watcher implements TextWatcher {
        @Override
        public void beforeTextChanged(CharSequence s, int a, int b, int c) {
        }

        @Override
        public void onTextChanged(CharSequence s, int a, int b, int c) {
        }
    }

    private void addSp(SpannableStringBuilder sb, String s, int color, boolean bold) {
        int st = sb.length();
        sb.append(s);
        sb.setSpan(new ForegroundColorSpan(color), st, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        if (bold) sb.setSpan(new StyleSpan(Typeface.BOLD), st, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    private GradientDrawable grad(int c1, int c2) {
        GradientDrawable g = new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, new int[]{c1, c2});
        g.setCornerRadius(dp(10));
        return g;
    }

    private int labelIndex(String lab) {
        for (int i = 0; i < Probes.LABELS.length; i++) if (Probes.LABELS[i].equals(lab)) return i;
        return -1;
    }

    /** Warnai ringkasan hasil: tiap grup metode punya warna sendiri. */
    private CharSequence colorize(String s) {
        SpannableStringBuilder sb = new SpannableStringBuilder();
        int gcol = TXT;
        boolean inGroups = false;
        for (String line : s.split("\n")) {
            String t = line.trim();
            int col = TXT;
            boolean bold = false;
            if (t.startsWith("#")) {
                col = MUTED;
            } else if (t.startsWith("\u2500\u2500")) {
                inGroups = true;
                bold = true;
                col = GOLD;
                String lab = t.replace("\u2500", "").trim();
                int p = lab.lastIndexOf(" (");
                if (p > 0) lab = lab.substring(0, p).trim();
                if (!lab.contains("+")) {
                    int mi = labelIndex(lab);
                    if (mi >= 0) col = MCOL[mi];
                }
                gcol = col;
            } else if (inGroups) {
                col = t.isEmpty() ? TXT : gcol;
            } else if (t.startsWith("ACTIVE ")) {
                col = LIME;
                bold = true;
            } else if (t.startsWith("Domain unik")) {
                col = ACC;
                bold = true;
            } else if (t.startsWith("Per metode")) {
                col = GOLD;
                bold = true;
            } else {
                for (int i = 0; i < Probes.LABELS.length; i++) {
                    if (t.startsWith(Probes.LABELS[i] + " ")) {
                        col = MCOL[i];
                        break;
                    }
                }
            }
            addSp(sb, line + "\n", col, bold);
        }
        return sb;
    }

    /** Setting lama (UA bawaan lama) dipindah ke default baru. */
    private void migrateCfg() {
        SharedPreferences.Editor ed = cfgPrefs.edit();
        boolean ch = false;
        if (Cfg.OLD_UA.equals(cfgPrefs.getString("user_agent", null))) {
            ed.putString("user_agent", Cfg.DEFAULT_UA);
            ch = true;
        }
        if (Cfg.OLD_PREFIX.equals(cfgPrefs.getString("ws_ua_prefix", null))) {
            ed.putString("ws_ua_prefix", "");
            ch = true;
        }
        String[][] old = {{"bridge_host", Cfg.OLD_BRIDGE}, {"sni", Cfg.OLD_BRIDGE}, {"host_header", Cfg.OLD_HOST}};
        for (String[] o : old) {
            if (o[1].equals(cfgPrefs.getString(o[0], null))) {
                ed.putString(o[0], Cfg.def(o[0]));
                ch = true;
            }
        }
        if (ch) ed.apply();
    }

    private void toast(String m) {
        Toast.makeText(this, m, Toast.LENGTH_SHORT).show();
    }

    // ================================================================== setting & state
    private boolean saveSettings(boolean toastOk) {
        if (etSet == null) return true;
        SharedPreferences.Editor ed = cfgPrefs.edit();
        String[] vals = new String[Cfg.FIELDS.length];
        for (int i = 0; i < Cfg.FIELDS.length; i++) {
            String[] f = Cfg.FIELDS[i];
            String v = etSet[i].getText().toString().trim();
            if (v.isEmpty() && !f[3].equals("o")) v = f[2];
            try {
                if (f[3].equals("n")) {
                    int x = Integer.parseInt(v);
                    if (f[0].equals("threads")) {
                        x = Math.max(1, Math.min(1000, x));
                    } else if (f[0].equals("retry")) {
                        x = Math.max(1, Math.min(10, x));
                    } else if (x < 1 || x > 65535) {
                        throw new NumberFormatException();
                    }
                    v = String.valueOf(x);
                } else if (f[3].equals("d")) {
                    if (Double.parseDouble(v) < 0) throw new NumberFormatException();
                }
            } catch (NumberFormatException ex) {
                etSet[i].setError("Tidak valid");
                return false;
            }
            vals[i] = v;
            ed.putString(f[0], v);
        }
        ed.apply();
        for (int i = 0; i < etSet.length; i++) {
            if (!etSet[i].getText().toString().equals(vals[i])) etSet[i].setText(vals[i]);
        }
        refreshCfgInfo();
        if (toastOk) toast("Setting tersimpan");
        return true;
    }

    private void saveState() {
        if (etTargets == null || etDns == null) return;
        SharedPreferences.Editor ed = statePrefs.edit();
        ed.putString("targets", etTargets.getText().toString());
        ed.putString("dns_targets", etDns.getText().toString());
        for (int i = 0; i < cbMethods.length; i++) ed.putBoolean("m_" + Probes.ALL[i], cbMethods[i].isChecked());
        if (qChecked != null) saveQtypes();
        ed.apply();
    }

    private void refreshCfgInfo() {
        Cfg c = Cfg.load(cfgPrefs);
        tvCfgInfo.setText("Bridge: " + c.s("bridge_host") + "\nSNI: " + c.s("sni")
                + "  \u00B7  Port " + c.s("port") + "/" + c.s("port_ssl")
                + "  \u00B7  Threads " + c.s("threads")
                + "  \u00B7  Timeout " + c.s("timeout") + "s  \u00B7  Retry " + c.s("retry") + "x");
    }

    // ================================================================== target & hitung
    private List<String> parseTargets(String raw) {
        LinkedHashSet<String> set = new LinkedHashSet<>();
        for (String line : raw.split("\\r?\\n")) {
            String l = line.trim();
            if (l.isEmpty() || l.startsWith("#")) continue;
            int c = l.indexOf(',');
            if (c >= 0) l = l.substring(0, c).trim();
            if (!l.isEmpty()) set.add(l);
        }
        return new ArrayList<>(set);
    }

    private List<String> selectedMethods() {
        List<String> m = new ArrayList<>();
        for (int i = 0; i < cbMethods.length; i++) if (cbMethods[i].isChecked()) m.add(Probes.ALL[i]);
        return m;
    }

    private final Runnable countTask = new Runnable() {
        @Override
        public void run() {
            refreshCount();
        }
    };

    private void scheduleCount() {
        ui.removeCallbacks(countTask);
        ui.postDelayed(countTask, 300);
    }

    private void refreshCount() {
        if (tvCount == null || etTargets == null) return;
        int n = parseTargets(etTargets.getText().toString()).size();
        int m = selectedMethods().size();
        int total = n * m;
        int[] sg = ScanRunner.suggest(total);
        tvCount.setText(n + " target \u00D7 " + m + " metode = " + total + " probes  \u00B7  saran threads "
                + sg[0] + "-" + sg[1]);
    }

    private void pickFile(EditText dest) {
        openDest = dest;
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        try {
            startActivityForResult(i, REQ_OPEN);
        } catch (Exception e) {
            toast("Tidak ada aplikasi pemilih file");
        }
    }

    private void pasteInto(EditText dest) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        ClipData cd = cm == null ? null : cm.getPrimaryClip();
        if (cd == null || cd.getItemCount() == 0) {
            toast("Clipboard kosong");
            return;
        }
        CharSequence t = cd.getItemAt(0).coerceToText(this);
        if (t == null || t.length() == 0) {
            toast("Clipboard kosong");
            return;
        }
        String cur = dest.getText().toString();
        if (!cur.isEmpty() && !cur.endsWith("\n")) cur += "\n";
        dest.setText(cur + t);
    }

    // ================================================================== scan
    private void toggleScan() {
        if (scanning) {
            runner.cancel();
            return;
        }
        List<String> targets = parseTargets(etTargets.getText().toString());
        if (targets.isEmpty()) {
            toast("Isi target dulu");
            return;
        }
        List<String> methods = selectedMethods();
        if (methods.isEmpty()) {
            toast("Pilih minimal 1 metode");
            return;
        }
        if (!saveSettings(false)) {
            toast("Ada setting yang tidak valid");
            selectTab(TAB_SET);
            return;
        }
        saveState();
        Cfg cfg = Cfg.load(cfgPrefs);

        scanning = true;
        btnStart.setText(STOP_TXT);
        btnStart.setTextColor(0xFFFFFFFF);
        btnStart.setBackground(grad(RED, ORANGE));
        updateKeepOn();
        logLines.clear();
        tvLog.setText("");
        int total = targets.size() * methods.size();
        pb.setMax(total);
        pb.setProgress(0);
        tvStatus.setText("0/" + total + "  \u00B7  ACTIVE 0");

        runner.start(targets, methods, cfg, new ScanRunner.Listener() {
            @Override
            public void onActive(Result r) {
                appendLog(r);
            }

            @Override
            public void onAnswer(Result r) {
                // Scanner SSH/Web tidak memakai jawaban-kosong DNS.
            }

            @Override
            public void onProgress(int done, int total, int active, int answered, double el) {
                updateProgress(done, total, active, el);
            }

            @Override
            public void onFinish(List<Result> results, boolean cancelled, double el) {
                finishScan(results, cancelled, el);
            }
        });
    }

    private void updateProgress(int done, int total, int active, double el) {
        pb.setProgress(done);
        double spd = el > 0 ? done / el : 0;
        int eta = done > 0 ? (int) ((el / done) * (total - done)) : 0;
        SpannableStringBuilder sb = new SpannableStringBuilder();
        addSp(sb, done + "/" + total, ACC, true);
        addSp(sb, "  \u00B7  ", MUTED, false);
        addSp(sb, "ACTIVE " + active, LIME, true);
        addSp(sb, "  \u00B7  " + String.format(Locale.US, "%.1f", spd) + "/s", GOLD, false);
        addSp(sb, "  \u00B7  ETA " + eta + "s", VIOLET, false);
        tvStatus.setText(sb);
    }

    private final Runnable renderLog = new Runnable() {
        @Override
        public void run() {
            logPosted = false;
            SpannableStringBuilder sb = new SpannableStringBuilder();
            for (CharSequence l : logLines) sb.append(l).append('\n');
            tvLog.setText(sb);
        }
    };

    private void appendLog(Result r) {
        String info = !r.fpMd5.isEmpty() ? r.fpMd5 : !r.httpStatus.isEmpty() ? r.httpStatus : r.sshBanner;
        int mi = Probes.indexOf(r.method);
        SpannableStringBuilder line = new SpannableStringBuilder();
        addSp(line, "ACTIVE ", LIME, true);
        addSp(line, String.format(Locale.US, "%-7s ", Probes.label(r.method)), mi >= 0 ? MCOL[mi] : TXT, true);
        addSp(line, r.target, TXT, false);
        addSp(line, "  " + Math.round(r.rttMs) + "ms", GOLD, false);
        if (!info.isEmpty()) addSp(line, "  " + info, MUTED, false);
        logLines.addLast(line);
        while (logLines.size() > 120) logLines.removeFirst();
        if (!logPosted) {
            logPosted = true;
            ui.postDelayed(renderLog, 250);
        }
    }

    private void finishScan(List<Result> results, boolean cancelled, double el) {
        scanning = false;
        updateKeepOn();
        btnStart.setText(START_TXT);
        btnStart.setTextColor(DARK);
        btnStart.setBackground(grad(GRN, ACC));
        ui.removeCallbacks(renderLog);
        renderLog.run();

        Cfg cfg = Cfg.load(cfgPrefs);
        Report.Built rb = Report.build(results, cfg);
        if (!cancelled || rb.active > 0) {
            lastSummary = rb.summary;
            lastTargets = rb.targets;
            lastCsv = rb.csv;
            statePrefs.edit().putString("last_summary", lastSummary)
                    .putString("last_targets", lastTargets)
                    .putString("last_csv", lastCsv).apply();
            refreshResult();
        }
        if (!cancelled) pb.setProgress(pb.getMax());
        SpannableStringBuilder st = new SpannableStringBuilder();
        addSp(st, cancelled ? "Dihentikan" : "Selesai", cancelled ? ORANGE : LIME, true);
        addSp(st, "  \u00B7  " + results.size() + " probe  \u00B7  " + String.format(Locale.US, "%.1f", el) + "s", MUTED, false);
        addSp(st, "  \u00B7  ACTIVE " + rb.active, LIME, true);
        addSp(st, "  \u00B7  " + rb.domains + " domain unik", ACC, true);
        tvStatus.setText(st);
        if (!cancelled) {
            toast(rb.active + " ACTIVE, " + rb.domains + " domain unik");
            selectTab(TAB_RES);
        }
    }

    // ================================================================== SlowDNS (DNSTT) checker
    private final Runnable dnsCountTask = new Runnable() {
        @Override
        public void run() {
            refreshDnsCount();
        }
    };

    private final Runnable dnsRenderLog = new Runnable() {
        @Override
        public void run() {
            dnsLogPosted = false;
            SpannableStringBuilder sb = new SpannableStringBuilder();
            for (CharSequence l : dnsLogLines) sb.append(l).append('\n');
            tvDnsLog.setText(sb);
        }
    };

    private View buildDnsTab() {
        LinearLayout s = col();
        s.setPadding(dp(14), dp(12), dp(14), dp(24));
        s.addView(tv("SlowDNS (DNSTT) Checker \u2013 kirim query TXT ke port 53 tiap resolver. Bisa 1 atau bulk.", 12, MUTED, false));

        s.addView(section("INFO JARINGAN", GOLD));
        tvDnsInfo = tv("Tekan \"Deteksi DNS Provider\" untuk membaca DNS jaringan yang sedang aktif.", 12, TXT, false);
        s.addView(tvDnsInfo);

        s.addView(section("RESOLVER (1 atau bulk)", VIOLET));
        etDns = new EditText(this);
        styleEdit(etDns, true);
        etDns.setHint("165.21.100.88\n1 IP per baris, boleh banyak (bulk)");
        etDns.setMinLines(5);
        etDns.setMaxLines(10);
        etDns.setGravity(Gravity.TOP | Gravity.START);
        etDns.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_URI);
        etDns.addTextChangedListener(new Watcher() {
            @Override
            public void afterTextChanged(Editable e) {
                ui.removeCallbacks(dnsCountTask);
                ui.postDelayed(dnsCountTask, 300);
            }
        });
        s.addView(etDns, new LinearLayout.LayoutParams(MATCH, WRAP));

        Button bDetect = btn("\uD83D\uDD0E  Deteksi DNS Provider", CARD, GOLD, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                detectDns();
            }
        });
        LinearLayout.LayoutParams pd = new LinearLayout.LayoutParams(MATCH, WRAP);
        pd.topMargin = dp(8);
        s.addView(bDetect, pd);

        LinearLayout r1 = row();
        r1.addView(btn("Muat file", CARD, ACC, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pickFile(etDns);
            }
        }), lpw(6));
        r1.addView(btn("Tempel", CARD, VIOLET, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pasteInto(etDns);
            }
        }), lpw(6));
        r1.addView(btn("Hapus", CARD, RED, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                etDns.setText("");
            }
        }), lpw(0));
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(MATCH, WRAP);
        p1.topMargin = dp(8);
        s.addView(r1, p1);

        s.addView(section("QTYPE RECORD \u2013 jenis query DNS", ORANGE));
        btnQtypes = btn("\uD83D\uDCCB  QTYPE: ...", CARD, ACC, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openQtypes();
            }
        });
        btnQtypes.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        s.addView(btnQtypes, new LinearLayout.LayoutParams(MATCH, WRAP));

        LinearLayout qr = row();
        qr.addView(btn("\u2713 Centang Semua (sekali klik)", CARD, LIME, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                setAllQtypes(true);
            }
        }), lpw(6));
        qr.addView(btn("\u2715 Kosongkan", CARD, RED, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                setAllQtypes(false);
            }
        }), lpw(0));
        LinearLayout.LayoutParams pq = new LinearLayout.LayoutParams(MATCH, WRAP);
        pq.topMargin = dp(8);
        s.addView(qr, pq);
        TextView qnote = tv("Probe = resolver \u00D7 qtype yang dicentang. Default: TXT (cek SlowDNS).",
                11, MUTED, false);
        qnote.setPadding(0, dp(6), 0, dp(2));
        s.addView(qnote);

        tvDnsCount = tv("", 12, GOLD, false);
        tvDnsCount.setPadding(0, dp(10), 0, dp(10));
        s.addView(tvDnsCount);

        btnDns = btn(DNS_START, VIOLET, DARK, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleDns();
            }
        });
        btnDns.setBackground(grad(VIOLET, PINK));
        btnDns.setTextSize(15);
        btnDns.setTypeface(Typeface.DEFAULT_BOLD);
        btnDns.setPadding(dp(10), dp(14), dp(10), dp(14));
        s.addView(btnDns, new LinearLayout.LayoutParams(MATCH, WRAP));

        pbDns = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        pbDns.setProgressTintList(ColorStateList.valueOf(VIOLET));
        pbDns.setProgressBackgroundTintList(ColorStateList.valueOf(LINE));
        LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(MATCH, dp(8));
        pp.topMargin = dp(14);
        s.addView(pbDns, pp);

        tvDnsStatus = tv("Siap.", 12, TXT, false);
        tvDnsStatus.setPadding(0, dp(8), 0, dp(4));
        s.addView(tvDnsStatus);

        tvDnsLog = tv("", 11, TXT, false);
        tvDnsLog.setTypeface(Typeface.MONOSPACE);
        s.addView(tvDnsLog);

        s.addView(section("HASIL SLOWDNS (hijau = data, biru = jawab kosong, merah = gagal)", LIME));
        btnDnsInfo = btn("ℹ  Info jawaban — DATA / KOSONG, tekan untuk detail", CARD, ACC, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openDnsAnswers();
            }
        });
        LinearLayout.LayoutParams pinfo = new LinearLayout.LayoutParams(MATCH, WRAP);
        pinfo.bottomMargin = dp(8);
        s.addView(btnDnsInfo, pinfo);

        LinearLayout r2 = row();
        r2.addView(btn("Salin IP aktif", CARD, LIME, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copy(lastDnsActive, "IP resolver aktif disalin");
            }
        }), lpw(6));
        r2.addView(btn("Simpan TXT", CARD, GOLD, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveFile("slowdns_", "txt", "text/plain", lastDnsSummary);
            }
        }), lpw(6));
        r2.addView(btn("Bagikan", CARD, ORANGE, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                shareText(lastDnsSummary);
            }
        }), lpw(0));
        s.addView(r2, new LinearLayout.LayoutParams(MATCH, WRAP));

        Button delDns = btn("\uD83D\uDDD1  Hapus hasil", CARD, RED, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmClear(lastDnsSummary.isEmpty(), new Runnable() {
                    @Override
                    public void run() {
                        clearDnsResults();
                    }
                });
            }
        });
        LinearLayout.LayoutParams pdd = new LinearLayout.LayoutParams(MATCH, WRAP);
        pdd.topMargin = dp(8);
        s.addView(delDns, pdd);

        tvDnsResult = tv("", 12, TXT, false);
        tvDnsResult.setTypeface(Typeface.MONOSPACE);
        tvDnsResult.setTextIsSelectable(true);
        tvDnsResult.setPadding(0, dp(12), 0, 0);
        s.addView(tvDnsResult);
        return s;
    }

    private void refreshDnsCount() {
        if (tvDnsCount == null || etDns == null) return;
        int n = parseTargets(etDns.getText().toString()).size();
        int q = selectedQtypes().size();
        tvDnsCount.setText(n + " resolver \u00D7 " + q + " qtype = " + (n * q) + " probe"
                + "  \u00B7  domain tes: " + Cfg.load(cfgPrefs).s("dns_domain"));
    }

    // ------------------------------------------------------------------ qtype
    private void initQtypes() {
        qChecked = new boolean[Qtypes.LABELS.length];
        String saved = statePrefs.getString("dns_qtypes", "TXT");
        List<String> sel = new ArrayList<>();
        for (String s : saved.split(",")) {
            s = s.trim();
            if (!s.isEmpty()) sel.add(s);
        }
        if (sel.isEmpty()) sel.add("TXT");
        for (int i = 0; i < Qtypes.LABELS.length; i++) {
            qChecked[i] = sel.contains(Qtypes.LABELS[i]);
        }
    }

    private List<String> selectedQtypes() {
        List<String> out = new ArrayList<>();
        if (qChecked == null) return out;
        for (int i = 0; i < Qtypes.LABELS.length; i++) {
            if (qChecked[i]) out.add(Qtypes.LABELS[i]);
        }
        return out;
    }

    private void saveQtypes() {
        StringBuilder sb = new StringBuilder();
        for (String q : selectedQtypes()) {
            if (sb.length() > 0) sb.append(',');
            sb.append(q);
        }
        statePrefs.edit().putString("dns_qtypes", sb.toString()).apply();
    }

    private void refreshQtypesUi() {
        if (btnQtypes == null) return;
        List<String> sel = selectedQtypes();
        String s;
        if (sel.isEmpty()) {
            s = "\uD83D\uDCCB  QTYPE: belum ada \u2013 tekan Centang Semua";
        } else {
            StringBuilder b = new StringBuilder("\uD83D\uDCCB  QTYPE: ")
                    .append(sel.size()).append(" dipilih  \u00B7  ");
            for (int i = 0; i < Math.min(sel.size(), 8); i++) {
                if (i > 0) b.append(' ');
                b.append(sel.get(i));
            }
            if (sel.size() > 8) b.append(" ...");
            s = b.toString();
        }
        btnQtypes.setText(s);
    }

    private void setAllQtypes(boolean on) {
        if (qChecked == null) initQtypes();
        for (int i = 0; i < qChecked.length; i++) qChecked[i] = on;
        saveQtypes();
        refreshQtypesUi();
        refreshDnsCount();
        toast(on ? Qtypes.LABELS.length + " qtype dicentang" : "Semua qtype dikosongkan");
    }

    private void openQtypes() {
        if (qChecked == null) initQtypes();
        final boolean[] cur = qChecked.clone();
        new AlertDialog.Builder(this)
                .setTitle("Pilih QTYPE (jenis record DNS)")
                .setMultiChoiceItems(Qtypes.LABELS, cur, new DialogInterface.OnMultiChoiceClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which, boolean isChecked) {
                        cur[which] = isChecked;
                    }
                })
                .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        qChecked = cur;
                        saveQtypes();
                        refreshQtypesUi();
                        refreshDnsCount();
                    }
                })
                .setNeutralButton("Semua", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        for (int i = 0; i < cur.length; i++) cur[i] = true;
                        qChecked = cur;
                        saveQtypes();
                        refreshQtypesUi();
                        refreshDnsCount();
                        toast(Qtypes.LABELS.length + " qtype dicentang");
                    }
                })
                .setNegativeButton("Batal", null)
                .show();
    }

    private static String qLabel(String method) {
        if (method != null && method.startsWith("slowdns_")) return method.substring(8);
        return method == null ? "" : method;
    }

    private static String rcodeName(int code) {
        switch (code) {
            case 0:
                return "NOERROR";
            case 1:
                return "FORMERR";
            case 2:
                return "SERVFAIL";
            case 3:
                return "NXDOMAIN";
            case 4:
                return "NOTIMP";
            case 5:
                return "REFUSED";
            case 6:
                return "YXDOMAIN";
            default:
                return "RCODE_" + code;
        }
    }

    /** Daftar semua probe yang menjawab NOERROR; ketuk satu baris untuk detail paket DNS. */
    private void openDnsAnswers() {
        final List<Result> answers = new ArrayList<>();
        int data = 0;
        for (Result r : lastDnsResults) {
            if (r.answered()) {
                answers.add(r);
                if (r.active()) data++;
            }
        }
        if (answers.isEmpty()) {
            toast("Belum ada jawaban NOERROR. Jalankan cek dulu.");
            return;
        }
        Collections.sort(answers, new Comparator<Result>() {
            @Override
            public int compare(Result a, Result b) {
                int c = a.target.compareTo(b.target);
                if (c != 0) return c;
                return qLabel(a.method).compareTo(qLabel(b.method));
            }
        });
        final CharSequence[] items = new CharSequence[answers.size()];
        for (int i = 0; i < answers.size(); i++) {
            Result r = answers.get(i);
            items[i] = String.format(Locale.US, "%-8s %-15s %4dms %s",
                    qLabel(r.method), r.target, Math.round(r.rttMs),
                    r.active() ? "DATA" : "KOSONG");
        }
        new AlertDialog.Builder(this)
                .setTitle("Jawaban DNS (" + answers.size() + ") · DATA " + data
                        + " · KOSONG " + (answers.size() - data))
                .setItems(items, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        showDnsAnswer(answers.get(which));
                    }
                })
                .setNegativeButton("Tutup", null)
                .show();
    }

    private void showDnsAnswer(Result r) {
        Cfg cfg = Cfg.load(cfgPrefs);
        String q = qLabel(r.method);
        int code = Qtypes.code(q);
        StringBuilder m = new StringBuilder();
        m.append("Resolver : ").append(r.target).append(" port ").append(r.port).append('\n');
        m.append("Domain   : ").append(cfg.s("dns_domain")).append('\n');
        m.append("QTYPE    : ").append(q).append(" (code ").append(code).append(")\n");
        m.append("Status   : ").append(r.active() ? "DATA — NOERROR, ada record"
                : r.answered() ? "KOSONG — NOERROR, 0 record" : r.verdict).append('\n');
        m.append("Latency  : ").append(String.format(Locale.US, "%.1f", r.rttMs)).append(" ms\n");
        m.append("RCODE    : ").append(r.dnsRcode >= 0 ? rcodeName(r.dnsRcode) : "-")
                .append(" (").append(r.dnsRcode).append(")\n");
        m.append("Jawaban  : ").append(r.dnsAnswerRrs).append(" RR di answer section · ")
                .append(r.dnsMatched).append(" cocok qtype ini\n");
        if (!r.dnsFirst.isEmpty()) m.append("Record   : ").append(r.dnsFirst).append('\n');
        m.append("Paket    : ").append(r.dnsBytes).append(" byte\n");
        m.append("Flags    : ").append(r.dnsFlags.isEmpty() ? "-" : r.dnsFlags).append('\n');
        if (!r.info.isEmpty()) m.append("Detail   : ").append(r.info).append('\n');
        m.append("Coba ke- : ").append(r.attempts);
        final String detail = m.toString();
        new AlertDialog.Builder(this)
                .setTitle("Detail jawaban " + q)
                .setMessage(detail)
                .setPositiveButton("Salin", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        copy(detail, "Detail jawaban disalin");
                    }
                })
                .setNegativeButton("Tutup", null)
                .show();
    }

    private void refreshDnsResult() {
        if (tvDnsResult == null) return;
        tvDnsResult.setText(lastDnsSummary.isEmpty() ? "Belum ada hasil. Jalankan cek dulu."
                : colorizeDns(lastDnsSummary));
    }

    /** Baca DNS jaringan aktif (seluler = DNS provider) lalu masukkan ke text area cek. */
    private void detectDns() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            toast("Tidak bisa membaca jaringan");
            return;
        }
        Network[] nets;
        try {
            nets = cm.getAllNetworks();
        } catch (Exception e) {
            toast("Gagal membaca jaringan");
            return;
        }
        List<String> found = new ArrayList<>();
        SpannableStringBuilder info = new SpannableStringBuilder();
        boolean privateDns = false;
        for (int pass = 0; pass < 2; pass++) {
            for (Network n : nets) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                LinkProperties lp = cm.getLinkProperties(n);
                if (caps == null || lp == null) continue;
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                boolean cell = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
                if ((pass == 0) != cell) continue;
                String label = cell ? "Seluler (DNS provider)"
                        : caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "WiFi" : "Jaringan lain";
                if (Build.VERSION.SDK_INT >= 28 && lp.isPrivateDnsActive()) privateDns = true;
                String ip4 = "-";
                for (LinkAddress la : lp.getLinkAddresses()) {
                    InetAddress a = la.getAddress();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
                        ip4 = a.getHostAddress();
                        break;
                    }
                }
                StringBuilder dl = new StringBuilder();
                for (InetAddress d : lp.getDnsServers()) {
                    String ip = d.getHostAddress();
                    if (ip == null) continue;
                    int pct = ip.indexOf('%');
                    if (pct > 0) ip = ip.substring(0, pct);
                    if (dl.length() > 0) dl.append(", ");
                    dl.append(ip);
                    found.add(ip);
                }
                addSp(info, label, cell ? ORANGE : ACC, true);
                addSp(info, "  IP " + ip4 + "\n", TXT, false);
                addSp(info, "   DNS: ", MUTED, false);
                addSp(info, (dl.length() == 0 ? "-" : dl.toString()) + "\n", LIME, true);
            }
        }
        if (found.isEmpty()) {
            addSp(info, "Tidak ada DNS terdeteksi. Pastikan data seluler atau WiFi aktif.", RED, false);
        }
        if (privateDns) {
            addSp(info, "Private DNS aktif: DNS provider bisa saja tidak dipakai sistem.", GOLD, false);
        }
        tvDnsInfo.setText(info);

        LinkedHashSet<String> have = new LinkedHashSet<>(parseTargets(etDns.getText().toString()));
        StringBuilder add = new StringBuilder();
        int added = 0;
        for (String ip : found) {
            if (have.add(ip)) {
                add.append(ip).append('\n');
                added++;
            }
        }
        if (added > 0) {
            String cur = etDns.getText().toString();
            if (!cur.isEmpty() && !cur.endsWith("\n")) cur += "\n";
            etDns.setText(cur + add);
        }
        toast(added > 0 ? added + " DNS ditambahkan ke daftar cek"
                : found.isEmpty() ? "DNS tidak terdeteksi" : "DNS sudah ada di daftar");
    }

    private void toggleDns() {
        if (dnsScanning) {
            dnsRunner.cancel();
            return;
        }
        List<String> targets = parseTargets(etDns.getText().toString());
        if (targets.isEmpty()) {
            toast("Isi resolver dulu atau tekan Deteksi DNS Provider");
            return;
        }
        List<String> qsel = selectedQtypes();
        if (qsel.isEmpty()) {
            toast("Pilih minimal 1 qtype \u2013 tekan Centang Semua");
            return;
        }
        if (!saveSettings(false)) {
            toast("Ada setting yang tidak valid");
            selectTab(TAB_SET);
            return;
        }
        saveState();
        Cfg cfg = Cfg.load(cfgPrefs);

        dnsScanning = true;
        btnDns.setText(STOP_TXT);
        btnDns.setTextColor(0xFFFFFFFF);
        btnDns.setBackground(grad(RED, ORANGE));
        updateKeepOn();
        dnsLogLines.clear();
        tvDnsLog.setText("");
        int totalProbes = targets.size() * qsel.size();
        pbDns.setMax(totalProbes);
        pbDns.setProgress(0);
        tvDnsStatus.setText("0/" + totalProbes + "  \u00B7  SUPPORT 0  \u00B7  DATA 0  \u00B7  KOSONG 0");

        List<String> methods = new ArrayList<>();
        for (String q : qsel) methods.add("slowdns_" + q);
        dnsRunner.start(targets, methods, cfg, new ScanRunner.Listener() {
            @Override
            public void onActive(Result r) {
                appendDnsLog(r);
            }

            @Override
            public void onAnswer(Result r) {
                appendDnsLog(r);
            }

            @Override
            public void onProgress(int done, int total, int active, int answered, double el) {
                pbDns.setProgress(done);
                double spd = el > 0 ? done / el : 0;
                int eta = done > 0 ? (int) ((el / done) * (total - done)) : 0;
                int kosong = Math.max(0, answered - active);
                SpannableStringBuilder sb = new SpannableStringBuilder();
                addSp(sb, done + "/" + total, ACC, true);
                addSp(sb, "  \u00B7  ", MUTED, false);
                addSp(sb, "SUPPORT " + answered, ACC, true);
                addSp(sb, "  DATA " + active, LIME, true);
                addSp(sb, "  KOSONG " + kosong, ACC, false);
                addSp(sb, "  \u00B7  BELUM " + (done - answered), ORANGE, false);
                addSp(sb, "  \u00B7  " + String.format(Locale.US, "%.1f", spd) + "/s", GOLD, false);
                addSp(sb, "  \u00B7  ETA " + eta + "s", VIOLET, false);
                tvDnsStatus.setText(sb);
            }

            @Override
            public void onFinish(List<Result> results, boolean cancelled, double el) {
                finishDns(results, cancelled, el);
            }
        });
    }

    private void appendDnsLog(Result r) {
        boolean data = r.active();
        SpannableStringBuilder line = new SpannableStringBuilder();
        addSp(line, data ? "DATA  " : "KOSONG", data ? LIME : ACC, true);
        addSp(line, "  " + String.format(Locale.US, "%-8s ", qLabel(r.method)), VIOLET, true);
        addSp(line, String.format(Locale.US, "%-16s", r.target), TXT, false);
        addSp(line, "  " + Math.round(r.rttMs) + "ms", GOLD, false);
        if (!r.info.isEmpty()) addSp(line, "  " + r.info, MUTED, false);
        dnsLogLines.addLast(line);
        while (dnsLogLines.size() > 40) dnsLogLines.removeFirst();
        if (!dnsLogPosted) {
            dnsLogPosted = true;
            ui.postDelayed(dnsRenderLog, 250);
        }
    }

    private void finishDns(List<Result> results, boolean cancelled, double el) {
        dnsScanning = false;
        updateKeepOn();
        btnDns.setText(DNS_START);
        btnDns.setTextColor(DARK);
        btnDns.setBackground(grad(VIOLET, PINK));
        ui.removeCallbacks(dnsRenderLog);
        dnsRenderLog.run();

        Cfg cfg = Cfg.load(cfgPrefs);
        lastDnsResults.clear();
        lastDnsResults.addAll(results);
        String[] out = buildDnsSummary(results, cfg);
        int act = 0, jawab = 0;
        for (Result r : results) {
            if (r.active()) act++;
            if (r.answered()) jawab++;
        }
        int kosong = jawab - act;
        int gagal = results.size() - jawab;
        if (!cancelled || act > 0) {
            lastDnsSummary = out[0];
            lastDnsActive = out[1];
            statePrefs.edit().putString("dns_last_summary", lastDnsSummary)
                    .putString("dns_last_active", lastDnsActive).apply();
            refreshDnsResult();
        }
        if (!cancelled) pbDns.setProgress(pbDns.getMax());
        SpannableStringBuilder st = new SpannableStringBuilder();
        addSp(st, cancelled ? "Dihentikan" : "Selesai", cancelled ? ORANGE : LIME, true);
        addSp(st, "  \u00B7  " + results.size() + " probe  \u00B7  "
                + String.format(Locale.US, "%.1f", el) + "s", MUTED, false);
        addSp(st, "  \u00B7  SUPPORT " + jawab, ACC, true);
        addSp(st, "  \u00B7  DATA " + act, LIME, true);
        addSp(st, "  \u00B7  KOSONG " + kosong, ACC, false);
        addSp(st, "  \u00B7  GAGAL " + gagal, RED, true);
        tvDnsStatus.setText(st);
        if (!cancelled) {
            toast(jawab + " jawaban: " + act + " data, " + kosong + " kosong, " + gagal + " gagal");
        }
    }

    /**
     * {ringkasan, daftar IP ber-data, jumlah resolver ber-record}.
     * Semua jawaban NOERROR (DATA maupun KOSONG) ditampilkan sejajar, termasuk ms.
     * Di bawah ada matriks qtype supaya semua qtype terpilih benar-benar terlihat.
     */
    private String[] buildDnsSummary(List<Result> rs, Cfg cfg) {
        TreeMap<String, List<Result>> byTarget = new TreeMap<>();
        for (Result r : rs) {
            List<Result> l = byTarget.get(r.target);
            if (l == null) {
                l = new ArrayList<>();
                byTarget.put(r.target, l);
            }
            l.add(r);
        }

        // Baris per-probe: DATA (ada record) dan KOSONG (NOERROR, 0 record) sejajar,
        // masing-masing membawa latensi ms dari paket DNS yang benar-benar masuk.
        List<String[]> answered = new ArrayList<>();
        int dataRows = 0, kosongRows = 0;
        for (Result r : rs) {
            if (!r.answered()) continue;
            boolean data = r.active();
            if (data) dataRows++;
            else kosongRows++;
            String detail = r.info.replace(',', ';').replace('\n', ' ').trim();
            answered.add(new String[]{
                    qLabel(r.method), r.target, String.valueOf(Math.round(r.rttMs)),
                    data ? "DATA" : "KOSONG", String.valueOf(r.dnsAnswerRrs),
                    String.valueOf(r.dnsMatched), String.valueOf(r.dnsBytes), detail
            });
        }
        Collections.sort(answered, new Comparator<String[]>() {
            @Override
            public int compare(String[] a, String[] b) {
                int c = a[1].compareTo(b[1]);
                if (c != 0) return c;
                return a[0].compareTo(b[0]);
            }
        });

        List<String[]> act = new ArrayList<>();
        List<String[]> kosongList = new ArrayList<>();
        TreeMap<String, Integer> fails = new TreeMap<>();
        StringBuilder ips = new StringBuilder();
        for (Map.Entry<String, List<Result>> e : byTarget.entrySet()) {
            List<String> ok = new ArrayList<>();
            List<String> emptyQs = new ArrayList<>();
            double best = 0, bestEmpty = 0;
            boolean anyAnswer = false;
            String failKey = null;
            for (Result r : e.getValue()) {
                if (r.active()) {
                    String q = qLabel(r.method);
                    if (!ok.contains(q)) ok.add(q);
                    if (best == 0 || r.rttMs < best) best = r.rttMs;
                    anyAnswer = true;
                } else if (r.answered()) {
                    anyAnswer = true;
                    String q = qLabel(r.method);
                    if (!emptyQs.contains(q)) emptyQs.add(q);
                    if (bestEmpty == 0 || r.rttMs < bestEmpty) bestEmpty = r.rttMs;
                } else if (failKey == null) {
                    failKey = r.verdict.equals("DEAD") && r.err != null ? r.err : r.verdict;
                }
            }
            if (!ok.isEmpty()) {
                Collections.sort(ok);
                StringBuilder tj = new StringBuilder();
                for (String t : ok) {
                    if (tj.length() > 0) tj.append(", ");
                    tj.append(t);
                }
                act.add(new String[]{e.getKey(), String.valueOf(Math.round(best)), tj.toString()});
                ips.append(e.getKey()).append('\n');
            } else if (anyAnswer) {
                Collections.sort(emptyQs);
                StringBuilder tj = new StringBuilder();
                for (String q : emptyQs) {
                    if (tj.length() > 0) tj.append(", ");
                    tj.append(q);
                }
                kosongList.add(new String[]{e.getKey(), String.valueOf(Math.round(bestEmpty)), tj.toString()});
            } else {
                String k = failKey == null ? "GAGAL" : failKey;
                Integer n = fails.get(k);
                fails.put(k, n == null ? 1 : n + 1);
            }
        }
        Collections.sort(act, new Comparator<String[]>() {
            @Override
            public int compare(String[] a, String[] b) {
                return Double.compare(Double.parseDouble(a[1]), Double.parseDouble(b[1]));
            }
        });
        int failResolvers = fails.size();
        StringBuilder sb = new StringBuilder();
        sb.append("# SLOWDNS / QTYPE CHECK - ")
                .append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())).append('\n');
        sb.append("# domain=").append(cfg.s("dns_domain")).append("  port=").append(cfg.s("dns_port"))
                .append("  qtype=").append(selectedQtypes().size()).append('\n');
        sb.append("JAWAB NOERROR ").append(answered.size())
                .append("  \u00B7  DATA ").append(dataRows)
                .append("  \u00B7  KOSONG ").append(kosongRows).append("\n\n");

        sb.append("\u2500\u2500 JAWAB (").append(answered.size())
                .append(") \u2014 DATA / KOSONG sejajar, semua tercatat ms \u2500\u2500\n");
        sb.append("# qtype,resolver,ms,status,answer_rr,matched,bytes,detail\n");
        for (String[] a : answered) {
            sb.append(a[0]).append(',').append(a[1]).append(',').append(a[2]).append("ms,")
                    .append(a[3]).append(',').append(a[4]).append(',').append(a[5]).append(',')
                    .append(a[6]).append(',').append(a[7]).append('\n');
        }

        sb.append("\n\u2500\u2500 RESOLVER BER-DATA (").append(act.size()).append(") \u2500\u2500\n");
        for (String[] a : act) {
            sb.append(a[0]).append("  ").append(a[1]).append("ms  [").append(a[2]).append("]\n");
        }
        sb.append("\n\u2500\u2500 RESOLVER HANYA KOSONG (").append(kosongList.size())
                .append(") \u2013 menjawab NOERROR tapi tanpa record \u2500\u2500\n");
        for (String[] a : kosongList) {
            sb.append(a[0]).append("  ").append(a[1]).append("ms  [").append(a[2]).append("]\n");
        }
        sb.append("\n\u2500\u2500 GAGAL (").append(failResolvers)
                .append(" resolver) \u2013 timeout / FORMERR / NOTIMP / REFUSED \u2500\u2500\n");
        for (Map.Entry<String, Integer> en : fails.entrySet()) {
            sb.append(en.getKey()).append(": ").append(en.getValue()).append('\n');
        }

        sb.append("\n\u2500\u2500 QTYPE MATRIX (semua qtype terpilih) \u2500\u2500\n");
        sb.append("# qtype,record,jawab-kosong,blokir\n");
        int sup = 0, data = 0;
        StringBuilder noList = new StringBuilder();
        for (String q : selectedQtypes()) {
            int rec = 0, empty = 0, blk = 0;
            for (Result r : rs) {
                if (!qLabel(r.method).equals(q)) continue;
                if (r.active()) rec++;
                else if (r.answered()) empty++;
                else blk++;
            }
            sb.append(q).append(',').append(rec).append(',').append(empty).append(',').append(blk).append('\n');
            if (rec + empty > 0) {
                sup++;
                if (rec > 0) data++;
            } else {
                if (noList.length() > 0) noList.append(", ");
                noList.append(q);
            }
        }
        sb.append("\n\u2500\u2500 RINGKASAN QTYPE \u2500\u2500\n");
        sb.append("SUPPORT (NOERROR) ").append(sup).append(" qtype  \u00B7  ada data ").append(data).append(" qtype\n");
        sb.append("TIDAK SUPPORT (").append(selectedQtypes().size() - sup).append("): ")
                .append(noList.length() == 0 ? "-" : noList.toString()).append('\n');
        return new String[]{sb.toString(), ips.toString(), String.valueOf(act.size())};
    }

    private CharSequence colorizeDns(String s) {
        SpannableStringBuilder sb = new SpannableStringBuilder();
        int mode = 0;
        for (String line : s.split("\n")) {
            String t = line.trim();
            if (t.startsWith("#")) {
                addSp(sb, line + "\n", MUTED, false);
            } else if (t.startsWith("\u2500\u2500 RESOLVER BER-DATA")) {
                mode = 1;
                addSp(sb, line + "\n", LIME, true);
            } else if (t.startsWith("\u2500\u2500 RESOLVER HANYA KOSONG")) {
                mode = 3;
                addSp(sb, line + "\n", ACC, true);
            } else if (t.startsWith("\u2500\u2500 JAWAB (")) {
                mode = 5;
                addSp(sb, line + "\n", ACC, true);
            } else if (t.startsWith("\u2500\u2500 GAGAL")) {
                mode = 2;
                addSp(sb, line + "\n", RED, true);
            } else if (t.startsWith("\u2500\u2500 QTYPE MATRIX")) {
                mode = 4;
                addSp(sb, line + "\n", GOLD, true);
            } else if (t.startsWith("JAWAB NOERROR")) {
                addSp(sb, line + "\n", ACC, true);
            } else if (mode == 1 && !t.isEmpty()) {
                int sp = t.indexOf("  ");
                if (sp > 0) {
                    addSp(sb, t.substring(0, sp), LIME, true);
                    addSp(sb, t.substring(sp) + "\n", GOLD, false);
                } else {
                    addSp(sb, t + "\n", LIME, true);
                }
            } else if (mode == 5 && !t.isEmpty() && !t.startsWith("#")) {
                String[] p = t.split(",", 8);
                if (p.length >= 4) {
                    boolean data = "DATA".equals(p[3]);
                    addSp(sb, String.format(Locale.US, "%-8s ", p[0]), data ? LIME : ACC, true);
                    addSp(sb, String.format(Locale.US, "%-15s ", p[1]), TXT, false);
                    addSp(sb, String.format(Locale.US, "%-6s ", p[2]), GOLD, false);
                    addSp(sb, p[3] + " ", data ? LIME : ACC, true);
                    if (p.length > 7 && !p[7].isEmpty()) addSp(sb, " " + p[7], MUTED, false);
                    sb.append('\n');
                } else {
                    addSp(sb, line + "\n", ACC, false);
                }
            } else if (mode == 3 && !t.isEmpty()) {
                int sp = t.indexOf("  ");
                if (sp > 0) {
                    addSp(sb, t.substring(0, sp), ACC, true);
                    addSp(sb, t.substring(sp) + "\n", GOLD, false);
                } else {
                    addSp(sb, line + "\n", ACC, false);
                }
            } else if (mode == 2 && !t.isEmpty()) {
                addSp(sb, line + "\n", RED, false);
            } else if (mode == 4 && !t.isEmpty()) {
                addSp(sb, line + "\n", MUTED, false);
            } else if (t.startsWith("SUPPORT (NOERROR)")) {
                addSp(sb, line + "\n", LIME, true);
            } else if (t.startsWith("TIDAK SUPPORT")) {
                addSp(sb, line + "\n", RED, true);
            } else {
                addSp(sb, line + "\n", TXT, false);
            }
        }
        return sb;
    }

    private void updateKeepOn() {
        if (scanning || dnsScanning) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }

    // ================================================================== hasil
    private void refreshResult() {
        if (tvResult == null) return;
        tvResult.setText(lastSummary.isEmpty() ? "Belum ada hasil. Jalankan scan dulu." : colorize(lastSummary));
    }

    /** Konfirmasi dulu sebelum hapus supaya tidak kepencet. */
    private void confirmClear(boolean empty, final Runnable onYes) {
        if (empty) {
            toast("Belum ada hasil");
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Hapus hasil?")
                .setMessage("Hasil yang tersimpan akan dihapus permanen.")
                .setPositiveButton("Hapus", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        onYes.run();
                    }
                })
                .setNegativeButton("Batal", null)
                .show();
    }

    private void clearResults() {
        lastSummary = "";
        lastTargets = "";
        lastCsv = "";
        statePrefs.edit().remove("last_summary").remove("last_targets").remove("last_csv").apply();
        refreshResult();
        toast("Hasil dihapus");
    }

    private void clearDnsResults() {
        lastDnsSummary = "";
        lastDnsActive = "";
        lastDnsResults.clear();
        statePrefs.edit().remove("dns_last_summary").remove("dns_last_active").apply();
        refreshDnsResult();
        toast("Hasil dihapus");
    }

    private void copy(String text, String okMsg) {
        if (text == null || text.isEmpty()) {
            toast("Belum ada hasil");
            return;
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("scan", text));
        toast(okMsg);
    }

    private void share() {
        shareText(lastSummary);
    }

    private void shareText(String text) {
        if (text == null || text.isEmpty()) {
            toast("Belum ada hasil");
            return;
        }
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(i, "Bagikan hasil"));
    }

    private void saveFile(String prefix, String ext, String mime, String content) {
        if (content == null || content.isEmpty()) {
            toast("Belum ada hasil");
            return;
        }
        pendingSave = content;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        i.putExtra(Intent.EXTRA_TITLE, prefix
                + new SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(new Date()) + "." + ext);
        try {
            startActivityForResult(i, REQ_SAVE);
        } catch (Exception e) {
            toast("Tidak bisa membuka penyimpanan");
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        Uri u = data.getData();
        try {
            if (req == REQ_OPEN) {
                InputStream is = getContentResolver().openInputStream(u);
                BufferedReader br = new BufferedReader(new InputStreamReader(is, "UTF-8"));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append('\n');
                br.close();
                (openDest != null ? openDest : etTargets).setText(sb.toString());
                toast("File dimuat");
            } else if (req == REQ_SAVE && pendingSave != null) {
                OutputStream os = getContentResolver().openOutputStream(u);
                os.write(pendingSave.getBytes("UTF-8"));
                os.close();
                pendingSave = null;
                toast("Tersimpan");
            }
        } catch (Exception e) {
            toast("Gagal: " + e.getMessage());
        }
    }
}
