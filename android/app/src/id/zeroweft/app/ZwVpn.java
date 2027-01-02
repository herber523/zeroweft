package id.zeroweft.app;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import org.json.JSONObject;

public class ZwVpn extends VpnService {
  private Thread worker;

  public int onStartCommand(Intent i, int f, int id) {
    startForegroundCompat();
    // Native start can block up to 10s waiting for the engine; never on main.
    worker = new Thread(() -> {
      try {
        String state = new StateStore(this).load();
        JSONObject info = new JSONObject(Native.localInfo(state));
        Builder b = new Builder()
            .setSession("zeroweft")
            .setMtu(1280)
            .addAddress(info.getString("ipv4"), 32)
            .addAddress(info.getString("ipv6"), 128)
            .addRoute("100.64.0.0", 10)
            .addRoute("fd7a::", 16)
            .addDnsServer("100.64.0.1");
        // Our own UDP/discovery traffic must not loop into the TUN.
        try { b.addDisallowedApplication(getPackageName()); }
        catch (Exception e) { Log.w("zeroweft", "addDisallowedApplication", e); }
        ParcelFileDescriptor tun = b.establish();
        if (tun == null) { Log.e("zeroweft", "establish returned null"); stopSelf(); return; }
        // Ownership of the fd moves to the Rust engine.
        String r = Native.start(state, getFilesDir().getAbsolutePath(), tun.detachFd());
        Log.i("zeroweft", "engine start: " + r);
        if (r.startsWith("error:")) stopSelf();
      } catch (Exception e) {
        Log.e("zeroweft", "vpn start failed", e);
        stopSelf();
      }
    }, "zw-vpn-start");
    worker.start();
    return START_STICKY;
  }

  private void startForegroundCompat() {
    String channelId = "zeroweft-vpn";
    NotificationManager nm = getSystemService(NotificationManager.class);
    if (nm != null && nm.getNotificationChannel(channelId) == null) {
      nm.createNotificationChannel(new NotificationChannel(
          channelId, "zeroweft VPN", NotificationManager.IMPORTANCE_LOW));
    }
    PendingIntent open = PendingIntent.getActivity(this, 0,
        new Intent(this, Main.class), PendingIntent.FLAG_IMMUTABLE);
    Notification n = new Notification.Builder(this, channelId)
        .setContentTitle("zeroweft")
        .setContentText("沒有中心。整張網。")
        .setSmallIcon(android.R.drawable.stat_sys_upload_done)
        .setContentIntent(open)
        .setOngoing(true)
        .build();
    if (Build.VERSION.SDK_INT >= 34) {
      startForeground(1, n, 0x40000000 /* FOREGROUND_SERVICE_TYPE_SPECIAL_USE, API 34 */);
    } else {
      startForeground(1, n);
    }
  }

  public void onDestroy() {
    // Native stop joins the engine thread; keep it off the main thread.
    new Thread(() -> Log.i("zeroweft", "engine stop: " + Native.stop()),
        "zw-vpn-stop").start();
    super.onDestroy();
  }
  public void onRevoke() {
    new Thread(() -> { Native.stop(); }, "zw-vpn-revoke").start();
    stopSelf();
  }
}
