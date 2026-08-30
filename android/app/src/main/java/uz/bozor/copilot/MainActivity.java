package uz.bozor.copilot;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * BOZOR COPILOT — Android qobig'i.
 *
 * Bu ilova mantiqni o'zida saqlamaydi: u sizning kompyuteringizdagi serverga
 * (http://<ip>:8040) ulanadi. Shuning uchun 3 ta bot, Scope gate, Policy,
 * hisobot — hammasi server tomonda, bir xil qoidalar bilan ishlaydi.
 *
 * Xavfsizlik siyosati (zararli dastur, AV/EDR evaziya, DoS, uchinchi shaxs,
 * firibgarlik — rad etiladi) Android'da ham, veb-da ham bir xil: u kodda,
 * sozlamada yoki promptda emas.
 */
public class MainActivity extends Activity {

    private static final String PREFS = "bozor";
    private static final String KEY_URL = "server_url";

    private SharedPreferences prefs;
    private WebView web;
    private FrameLayout root;
    private String currentUrl = "";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#070b12"));
        setContentView(root);

        String saved = prefs.getString(KEY_URL, "");
        if (saved == null || saved.trim().isEmpty()) {
            showSetup("");
        } else {
            connect(saved.trim());
        }
    }

    /* ---------------------------------------------------- ulanish ekrani */

    private void showSetup(String err) {
        root.removeAllViews();

        ScrollView sc = new ScrollView(this);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int p = dp(22);
        box.setPadding(p, p, p, p);

        TextView title = new TextView(this);
        title.setText("BOZOR COPILOT");
        title.setTextColor(Color.parseColor("#4cc2ff"));
        title.setTextSize(20f);
        box.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Server manzilini kiriting — o'sha kompyuterda `python3 server.py` ishlab turishi kerak.\n"
                + "Masalan: http://192.168.1.20:8040\n\n"
                + "Telefon va kompyuter bitta Wi-Fi tarmog'ida bo'lsin.");
        sub.setTextColor(Color.parseColor("#8fa3bd"));
        sub.setTextSize(13f);
        sub.setPadding(0, dp(10), 0, dp(14));
        box.addView(sub);

        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        String saved = prefs.getString(KEY_URL, "");
        input.setHint("http://<kompyuter-ip>:8040");
        input.setText(saved == null ? "" : saved);
        input.setTextColor(Color.WHITE);
        input.setHintTextColor(Color.parseColor("#5a6b82"));
        box.addView(input);

        if (err != null && !err.isEmpty()) {
            TextView e = new TextView(this);
            e.setText(err);
            e.setTextColor(Color.parseColor("#fb7185"));
            e.setTextSize(12.5f);
            e.setPadding(0, dp(10), 0, 0);
            box.addView(e);
        }

        Button go = new Button(this);
        go.setText("Ulanish");
        go.setOnClickListener(v -> {
            String url = normalize(input.getText().toString().trim());
            if (url.isEmpty()) {
                showSetup("Manzil bo'sh. http:// bilan yozing.");
                return;
            }
            prefs.edit().putString(KEY_URL, url).apply();
            connect(url);
        });
        box.addView(go);

        TextView note = new TextView(this);
        note.setText("Eslatma: dastur faqat yozma ruxsat berilgan (scope'dagi) nishonlar "
                + "uchun yordam beradi. Zararli dastur, AV/EDR'dan qochish, DoS va begona "
                "hisoblar bo'yicha so'rovlar — Android'da ham rad etiladi.");
        note.setTextColor(Color.parseColor("#63768e"));
        note.setTextSize(11.5f);
        note.setPadding(0, dp(16), 0, 0);
        box.addView(note);

        sc.addView(box);
        root.addView(sc);
    }

    private static String normalize(String raw) {
        if (raw.isEmpty()) return "";
        if (!raw.startsWith("http://") && !raw.startsWith("https://")) raw = "http://" + raw;
        if (raw.endsWith("/")) raw = raw.substring(0, raw.length() - 1);
        return raw;
    }

    private int dp(int v) {
        return Math.round(getResources().getDisplayMetrics().density * v);
    }

    /* ---------------------------------------------------- WebView */

    private void connect(String url) {
        currentUrl = url;
        root.removeAllViews();

        web = new WebView(this);
        web.setBackgroundColor(Color.parseColor("#070b12"));
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setTextZoom(100);

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                String base = Uri.parse(currentUrl).getHost();
                boolean internal = u.getHost() != null && u.getHost().equalsIgnoreCase(base);
                if (!internal) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, u));
                    } catch (Exception ignored) {
                    }
                    return true;
                }
                return false;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError e) {
                if (req.isForMainFrame()) {
                    showSetup("Ulanib bo'lmadi: " + e.getDescription() + "\n"
                            + "Serverni tekshiring: " + currentUrl);
                }
            }
        });

        web.setDownloadListener((u, ua, cd, mime, len) -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(u)));
            } catch (Exception ignored) {
            }
        });

        root.addView(web, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        web.loadUrl(currentUrl + "/");
    }

    /* ---------------------------------------------------- menyu */

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        menu.add(0, 1, 0, "Yangilash");
        menu.add(0, 2, 1, "Serverni almashtirish");
        menu.add(0, 3, 2, "Hisobot (.md)");
        menu.add(0, 4, 3, "Holat (API)");
        menu.add(0, 5, 4, "Haqida");
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();
        if (id == 1 && web != null) {
            web.reload();
            return true;
        }
        if (id == 2) {
            showSetup("");
            return true;
        }
        if (id == 3) {
            openExternal(currentUrl + "/api/report.md");
            return true;
        }
        if (id == 4) {
            openExternal(currentUrl + "/api/orchestrator");
            return true;
        }
        if (id == 5) {
            about();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void openExternal(String u) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(u)));
        } catch (Exception e) {
            android.widget.Toast.makeText(this, "Ochib bo'lmadi: " + u, android.widget.Toast.LENGTH_LONG).show();
        }
    }

    private void about() {
        String msg = "BOZOR COPILOT 1.0\n\n"
                + "3 ta bot (RECON · WEB/API · WIN/AD+REPORT) + ordinator.\n"
                + "Ma'lumotlar shu tarmoqdagi serverda saqlanadi; tashqariga uzatilmaydi.\n\n"
                + "Qoidalar: imzolangan scope ichida to'liq yordam. Zararli dastur, "
                + "AV/EDR'dan qochish, DoS, begona akkaunt/telefon/WiFi, ma'lumot o'g'irlash "
                + "— rad etiladi. Bu o'zgartirib bo'lmaydigan qism.\n\n"
                + "O'z lab'ingiz/CTF uchun: Policy → advisory rejim.";
        new android.app.AlertDialog.Builder(this)
                .setTitle("Haqida")
                .setMessage(msg)
                .setPositiveButton("OK", null)
                .show();
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (web != null) {
            web.destroy();
        }
        super.onDestroy();
    }
}
