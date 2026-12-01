package com.allinone.scanner;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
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
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {

    static final int BG = 0xFF0B1220, CARD = 0xFF121B2E, LINE = 0xFF22304A, TXT = 0xFFE5E7EB,
            MUTED = 0xFF94A3B8, ACC = 0xFF22D3EE, GRN = 0xFF22C55E, RED = 0xFFEF4444, DARK = 0xFF06222B;
    static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT, WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;
    static final int REQ_OPEN = 11, REQ_SAVE = 12;
    static final int GOLD = 0xFFFBBF24, VIOLET = 0xFFA78BFA, ORANGE = 0xFFFB923C, PINK = 0xFFF472B6, LIME = 0xFF4ADE80;
    static final int[] MCOL = {0xFF22D3EE, 0xFFA78BFA, 0xFF4ADE80, 0xFFFB923C, 0xFFF472B6};
    static final int[] PAL = {0xFF22D3EE, 0xFFA78BFA, 0xFF4ADE80, 0xFFFB923C, 0xFFF472B6, 0xFFFBBF24};
    static final int[] TABCOL = {0xFF22D3EE, 0xFF4ADE80, 0xFFFB923C};
    static final String START_TXT = "\u25B6  MULAI SCAN", STOP_TXT = "\u25A0  STOP";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ScanRunner runner = new ScanRunner();

    private SharedPreferences cfgPrefs, statePrefs;
    private boolean scanning;
    private int curTab = -1;

    private final View[] tabs = new View[3];
    private final TextView[] tabBtns = new TextView[3];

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

        setContentView(buildUi());

        etTargets.setText(statePrefs.getString("targets", ""));
        for (int i = 0; i < cbMethods.length; i++) {
            cbMethods[i].setChecked(statePrefs.getBoolean("m_" + Probes.ALL[i], true));
        }
        refreshCfgInfo();
        refreshCount();
        refreshResult();
        selectTab(0);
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
        if (isFinishing()) runner.shutdown();
    }

    @Override
    public void onBackPressed() {
        if (curTab != 0) {
            selectTab(0);
        } else if (scanning) {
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
        tabs[1] = scrollOf(buildResultTab());
        tabs[2] = scrollOf(buildSettingTab());
        for (View t : tabs) content.addView(t, new FrameLayout.LayoutParams(MATCH, MATCH));
        root.addView(content, new LinearLayout.LayoutParams(MATCH, 0, 1f));

        LinearLayout bar = row();
        bar.setBackgroundColor(CARD);
        String[] names = {"\uD83D\uDD0D SCAN", "\u2705 HASIL", "\u2699 SETTING"};
        for (int i = 0; i < 3; i++) {
            final int idx = i;
            TextView t = tv(names[i], 13, MUTED, true);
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
                pickFile();
            }
        }), lpw(6));
        r1.addView(btn("Tempel", CARD, VIOLET, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pasteTargets();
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
                saveFile("txt", "text/plain", lastSummary);
            }
        }), lpw(6));
        r2.addView(btn("Simpan CSV (lengkap)", CARD, GOLD, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveFile("csv", "text/csv", lastCsv);
            }
        }), lpw(0));
        LinearLayout.LayoutParams p2 = new LinearLayout.LayoutParams(MATCH, WRAP);
        p2.topMargin = dp(8);
        s.addView(r2, p2);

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
        if (curTab == 2 && i != 2) saveSettings(false);
        curTab = i;
        for (int k = 0; k < 3; k++) {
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
        if (etTargets == null) return;
        SharedPreferences.Editor ed = statePrefs.edit();
        ed.putString("targets", etTargets.getText().toString());
        for (int i = 0; i < cbMethods.length; i++) ed.putBoolean("m_" + Probes.ALL[i], cbMethods[i].isChecked());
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

    private void pickFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        try {
            startActivityForResult(i, REQ_OPEN);
        } catch (Exception e) {
            toast("Tidak ada aplikasi pemilih file");
        }
    }

    private void pasteTargets() {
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
        String cur = etTargets.getText().toString();
        if (!cur.isEmpty() && !cur.endsWith("\n")) cur += "\n";
        etTargets.setText(cur + t);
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
            selectTab(2);
            return;
        }
        saveState();
        Cfg cfg = Cfg.load(cfgPrefs);

        scanning = true;
        btnStart.setText(STOP_TXT);
        btnStart.setTextColor(0xFFFFFFFF);
        btnStart.setBackground(grad(RED, ORANGE));
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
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
            public void onProgress(int done, int total, int active, double el) {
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
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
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
            selectTab(1);
        }
    }

    // ================================================================== hasil
    private void refreshResult() {
        if (tvResult == null) return;
        tvResult.setText(lastSummary.isEmpty() ? "Belum ada hasil. Jalankan scan dulu." : colorize(lastSummary));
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
        if (lastSummary.isEmpty()) {
            toast("Belum ada hasil");
            return;
        }
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TEXT, lastSummary);
        startActivity(Intent.createChooser(i, "Bagikan hasil"));
    }

    private void saveFile(String ext, String mime, String content) {
        if (content == null || content.isEmpty()) {
            toast("Belum ada hasil");
            return;
        }
        pendingSave = content;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        i.putExtra(Intent.EXTRA_TITLE, "aio_active_"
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
                etTargets.setText(sb.toString());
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
