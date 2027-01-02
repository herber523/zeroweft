package id.zeroweft.app;
import android.app.Activity; import android.content.Intent; import android.net.VpnService;
import android.os.*; import android.view.Gravity; import android.widget.*;
import android.graphics.*; import android.graphics.drawable.GradientDrawable;
import java.util.*; import java.util.concurrent.*; import java.util.concurrent.atomic.*;
import android.content.*; import org.json.*;

public class Main extends Activity {
  TextView status, detail, down, up, summary, relayInfo;
  Button toggle; MeshView mesh; EditText enrollInput; LinearLayout enrollBox;
  boolean on = false, enrolled = false;
  List<Peer> peers = new ArrayList<>();
  List<Double> history = new ArrayList<>();
  Handler handler = new Handler(Looper.getMainLooper());
  // One background executor for all JNI/Keystore work (enroll, localInfo,
  // status poll) instead of spawning a thread per call.
  final ExecutorService bg = Executors.newSingleThreadExecutor(r -> {
    Thread t = new Thread(r, "zw-bg"); t.setDaemon(true); return t;
  });
  final AtomicBoolean statusInFlight = new AtomicBoolean(false);
  BroadcastReceiver revokeReceiver;
  StateStore store() { return new StateStore(this); }

  GradientDrawable card(int bg, int r) { GradientDrawable g = new GradientDrawable();
    g.setColor(bg); g.setCornerRadius(r); return g; }
  TextView tv(String s, int size, int color, boolean bold) { TextView t = new TextView(this);
    t.setText(s); t.setTextSize(size); t.setTextColor(color);
    if (bold) t.setTypeface(Typeface.DEFAULT_BOLD); return t; }
  String fmt(double v) { return String.format(Locale.US, "%.1f", v); }

  protected void onCreate(Bundle b) { super.onCreate(b);
    LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
    root.setPadding(64, 72, 64, 56); root.setBackgroundColor(Color.parseColor("#070B16"));
    LinearLayout head = new LinearLayout(this);
    TextView title = tv("zeroweft", 26, Color.WHITE, true);
    head.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
    head.addView(tv("⚙", 22, Color.parseColor("#7C8DB0"), false));
    root.addView(head);
    root.addView(tv("去中心化網路來了", 14, Color.parseColor("#7C8DB0"), false));

    mesh = new MeshView(this);
    root.addView(mesh, new LinearLayout.LayoutParams(-1, 430));
    mesh.listener = i -> showPeer(i);

    // enroll box (shown until enrolled)
    enrollBox = new LinearLayout(this); enrollBox.setOrientation(LinearLayout.VERTICAL);
    enrollBox.setBackground(card(Color.parseColor("#101828"), 36));
    enrollBox.setPadding(44, 40, 44, 40);
    enrollBox.addView(tv("加入網路", 19, Color.WHITE, true));
    enrollBox.addView(tv("貼上管理員給的 zw:// 連結", 13, Color.parseColor("#93A5C4"), false));
    enrollInput = new EditText(this); enrollInput.setHint("zw://e/...");
    enrollInput.setTextColor(Color.WHITE); enrollInput.setHintTextColor(Color.parseColor("#4B5A78"));
    enrollInput.setSingleLine(true);
    enrollBox.addView(enrollInput);
    Button join = new Button(this); join.setText("加入"); join.setTextColor(Color.WHITE);
    join.setBackground(card(Color.parseColor("#2563EB"), 999));
    join.setOnClickListener(v -> doEnroll(enrollInput.getText().toString()));
    enrollBox.addView(join);
    Button scan = new Button(this); scan.setText("掃 QR 加入"); scan.setTextColor(Color.WHITE);
    scan.setBackground(card(Color.parseColor("#1F2A44"), 999));
    scan.setOnClickListener(v -> {
      // ZXing-compatible scan intent; falls back to paste when no scanner app.
      Intent i = new Intent("com.google.zxing.client.android.SCAN");
      i.putExtra("SCAN_MODE", "QR_CODE_MODE");
      try { startActivityForResult(i, 2); }
      catch (Exception e) { detail.setText("沒有掃描 App，請貼上連結"); }
    });
    enrollBox.addView(scan);
    root.addView(enrollBox);

    LinearLayout cardV = new LinearLayout(this); cardV.setOrientation(LinearLayout.VERTICAL);
    cardV.setBackground(card(Color.parseColor("#101828"), 36)); cardV.setPadding(44, 38, 44, 38);
    LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(-1, -2); clp.topMargin = 28;
    cardV.setLayoutParams(clp);
    status = tv("●  未連線", 19, Color.parseColor("#FFB454"), true); cardV.addView(status);
    LinearLayout rates = new LinearLayout(this); rates.setPadding(0, 18, 0, 0);
    LinearLayout dcol = new LinearLayout(this); dcol.setOrientation(LinearLayout.VERTICAL);
    dcol.addView(tv("下載 Mbps", 12, Color.parseColor("#7C8DB0"), false));
    down = tv("0.0", 30, Color.WHITE, true); dcol.addView(down);
    LinearLayout ucol = new LinearLayout(this); ucol.setOrientation(LinearLayout.VERTICAL);
    ucol.setPadding(64, 0, 0, 0);
    ucol.addView(tv("上傳 Mbps", 12, Color.parseColor("#7C8DB0"), false));
    up = tv("0.0", 30, Color.WHITE, true); ucol.addView(up);
    rates.addView(dcol); rates.addView(ucol); cardV.addView(rates);
    Spark spark = new Spark(this);
    cardV.addView(spark, new LinearLayout.LayoutParams(-1, 90));
    summary = tv("", 13, Color.parseColor("#93A5C4"), false); cardV.addView(summary);
    detail = tv("", 13, Color.parseColor("#93A5C4"), false); detail.setPadding(0, 10, 0, 0);
    cardV.addView(detail);
    relayInfo = tv("", 13, Color.parseColor("#93A5C4"), false); relayInfo.setPadding(0, 6, 0, 0);
    cardV.addView(relayInfo);
    root.addView(cardV);

    toggle = new Button(this); toggle.setText("連線"); toggle.setTextSize(18);
    toggle.setTextColor(Color.WHITE); toggle.setBackground(card(Color.parseColor("#2563EB"), 999));
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, 140); lp.topMargin = 44;
    toggle.setLayoutParams(lp);
    toggle.setOnClickListener(v -> {
      if (!on) { Intent i = VpnService.prepare(this);
        if (i != null) startActivityForResult(i, 1); else startVpn();
      } else stopVpn();
    });
    root.addView(toggle);
    TextView foot = tv("沒有中心。整張網。", 12, Color.parseColor("#4B5A78"), false);
    foot.setGravity(Gravity.CENTER); foot.setPadding(0, 36, 0, 0); root.addView(foot);
    ScrollView scroll = new ScrollView(this); scroll.addView(root);
    scroll.setBackgroundColor(Color.parseColor("#070B16"));
    setContentView(scroll);
    refreshEnrolled();
    handleDeepLink(getIntent());
  }
  // A BROWSABLE zw:// link must never silently enroll: any webpage could
  // redirect here. Prefill only; the user taps Join to confirm.
  void handleDeepLink(Intent intent) {
    if (intent == null || intent.getData() == null
        || !"zw".equals(intent.getData().getScheme())) return;
    enrollInput.setText(intent.getData().toString());
    enrollBox.setVisibility(android.view.View.VISIBLE);
    detail.setText("已填入加入連結，確認來源後按「加入」");
  }
  protected void onNewIntent(Intent intent) {
    super.onNewIntent(intent); setIntent(intent); handleDeepLink(intent);
  }
  protected void onResume() { super.onResume(); handler.removeCallbacksAndMessages(null);
    handler.postDelayed(this::poll, 1000);
    revokeReceiver = new BroadcastReceiver() {
      public void onReceive(Context c, Intent i) {
        on = false; setDisconnectedUi();
        detail.setText("VPN 權限已被系統收回");
      }
    };
    IntentFilter f = new IntentFilter(ZwVpn.ACTION_REVOKED);
    if (Build.VERSION.SDK_INT >= 33) registerReceiver(revokeReceiver, f, 4 /* RECEIVER_NOT_EXPORTED, API 33 */);
    else registerReceiver(revokeReceiver, f);
  }
  protected void onPause() { handler.removeCallbacksAndMessages(null);
    if (revokeReceiver != null) { unregisterReceiver(revokeReceiver); revokeReceiver = null; }
    super.onPause(); }

  void refreshEnrolled() {
    // Keystore load + JNI localInfo off the main thread.
    bg.execute(() -> {
      String info = Native.localInfo(store().load());
      runOnUiThread(() -> applyEnrolled(info));
    });
  }
  void applyEnrolled(String info) {
    enrolled = !info.startsWith("error:");
    // A pending deep-link prefill stays visible for explicit confirmation.
    boolean pendingLink = enrollInput.getText().toString().startsWith("zw://");
    enrollBox.setVisibility(enrolled && !pendingLink
        ? android.view.View.GONE : android.view.View.VISIBLE);
    toggle.setEnabled(enrolled);
    toggle.setAlpha(enrolled ? 1f : 0.4f);
    if (enrolled) {
      try { JSONObject o = new JSONObject(info);
        peers.clear();
        peers.add(new Peer("這台手機", o.getString("ipv4"), "self", 0, 0, 0, 0.5f, 0.52f));
        mesh.peers = peers; mesh.invalidate();
        if (!pendingLink)
          detail.setText(o.getString("name") + " · " + o.getString("ipv4"));
        String relay = o.optString("relay_url", "");
        relayInfo.setText(relay.isEmpty() || relay.equals("null")
            ? "relay：未設定（僅直連 / peer relay）"
            : "relay：" + relay);
      } catch (Exception e) { detail.setText(info); }
    } else if (!pendingLink) {
      detail.setText("尚未加入網路");
      relayInfo.setText("");
    }
  }

  volatile String statusCache = "{\"running\":false}";
  void poll() {
    if (on) {
      if (statusInFlight.compareAndSet(false, true)) {
        bg.execute(() -> {
          try { statusCache = Native.status(); }
          finally { statusInFlight.set(false); }
        });
      }
      try {
        JSONObject s = new JSONObject(statusCache);
        JSONArray arr = s.optJSONArray("peers");
        double d = 0, u = 0; int direct = 0, relay = 0, offline = 0;
        List<Peer> next = new ArrayList<>();
        if (!peers.isEmpty()) next.add(peers.get(0));
        if (arr != null) for (int i = 0; i < arr.length(); i++) {
          JSONObject p = arr.getJSONObject(i);
          JSONObject path = p.optJSONObject("path");
          String kind = path == null ? "offline" : path.optString("kind", "offline");
          if (kind.equals("direct")) direct++; else if (kind.equals("relayed")) relay++; else offline++;
          double pd = p.optLong("rx_bps") / 1e6, pu = p.optLong("tx_bps") / 1e6;
          d += pd; u += pu;
          String ip = p.optJSONArray("allowed_ips") != null && p.getJSONArray("allowed_ips").length() > 0
              ? p.getJSONArray("allowed_ips").getString(0) : "";
          int n = Math.max(1, arr.length());
          double ang = -Math.PI / 2 + 2 * Math.PI * i / n;
          String pname = p.optString("name", "");
          if (pname.isEmpty() || pname.equals("null"))
            pname = p.optString("node_id").substring(0, 6);
          next.add(new Peer(pname, ip,
              kind.equals("relayed") ? "relay" : kind, pd, pu,
              (int) p.optDouble("rtt_ms", 0),
              (float) (0.5 + 0.36 * Math.cos(ang)), (float) (0.52 + 0.32 * Math.sin(ang))));
        }
        peers = next; mesh.peers = peers; mesh.connected = true; mesh.invalidate();
        down.setText(fmt(d)); up.setText(fmt(u));
        history.add(d + u); if (history.size() > 60) history.remove(0);
        long rv = s.optLong("roster_version", 0);
        summary.setText((arr == null ? 0 : arr.length()) + " 個節點 · " + direct
            + " 直連 · " + relay + " relay · " + offline + " 離線"
            + (rv > 0 ? " · roster v" + rv : ""));
      } catch (Exception e) { /* status not ready yet */ }
    }
    handler.postDelayed(this::poll, 1000);
  }

  void showPeer(int i) {
    if (i < 0 || i >= peers.size()) { return; }
    Peer p = peers.get(i);
    detail.setText(p.name + " · " + p.ip + " · " + p.path
        + (p.latencyMs > 0 ? " · " + p.latencyMs + " ms" : "")
        + " · ↓" + fmt(p.downMbps) + " ↑" + fmt(p.upMbps) + " Mbps");
  }

  class Spark extends android.view.View {
    Spark(android.content.Context c) { super(c); }
    protected void onDraw(Canvas cv) {
      if (history.size() < 2) return;
      Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
      paint.setColor(Color.parseColor("#3B82F6")); paint.setStrokeWidth(5);
      paint.setStyle(Paint.Style.STROKE);
      double max = 0.1; for (double v : history) max = Math.max(max, v);
      Path path = new Path();
      for (int i = 0; i < history.size(); i++) {
        float x = getWidth() * i / 59f;
        float y = getHeight() - (float) (history.get(i) / max) * (getHeight() - 8) - 4;
        if (i == 0) path.moveTo(x, y); else path.lineTo(x, y);
      }
      cv.drawPath(path, paint);
      postInvalidateDelayed(1000);
    }
  }

  void doEnroll(String uri) {
    // Native enroll does crypto + Keystore I/O; keep it off the main thread.
    bg.execute(() -> {
      String r = Native.enroll(uri);
      if (r.startsWith("error:")) {
        runOnUiThread(() -> detail.setText(r)); return;
      }
      try { store().save(r); runOnUiThread(this::refreshEnrolled); }
      catch (Exception e) {
        runOnUiThread(() -> detail.setText("error: Keystore save failed: " + e));
      }
    });
  }
  protected void onActivityResult(int r, int c, Intent d) {
    if (r == 2) { // QR scan result
      if (c == RESULT_OK && d != null) {
        String contents = d.getStringExtra("SCAN_RESULT");
        if (contents != null) { enrollInput.setText(contents); doEnroll(contents); }
      }
      return;
    }
    if (c == RESULT_OK) startVpn(); else status.setText("●  權限被拒");
  }
  void startVpn() {
    startService(new Intent(this, ZwVpn.class)); on = true;
    status.setText("●  已連線"); status.setTextColor(Color.parseColor("#4ADE80"));
    toggle.setText("中斷"); toggle.setBackground(card(Color.parseColor("#1F2A44"), 999));
  }
  void stopVpn() {
    stopService(new Intent(this, ZwVpn.class)); on = false;
    setDisconnectedUi();
  }
  void setDisconnectedUi() {
    status.setText("●  未連線"); status.setTextColor(Color.parseColor("#FFB454"));
    toggle.setText("連線"); toggle.setBackground(card(Color.parseColor("#2563EB"), 999));
    down.setText("0.0"); up.setText("0.0"); mesh.connected = false; mesh.invalidate();
  }
}
