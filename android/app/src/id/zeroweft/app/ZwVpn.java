package id.zeroweft.app;
import android.content.Intent; import android.net.VpnService; import android.os.ParcelFileDescriptor;
import android.util.Log; import org.json.JSONObject;

public class ZwVpn extends VpnService {
  public int onStartCommand(Intent i, int f, int id) {
    try {
      String dir = getFilesDir().getAbsolutePath();
      JSONObject info = new JSONObject(Native.localInfo(dir));
      ParcelFileDescriptor tun = new Builder()
          .setSession("zeroweft")
          .setMtu(1280)
          .addAddress(info.getString("ipv4"), 32)
          .addAddress(info.getString("ipv6"), 128)
          .addRoute("100.64.0.0", 10)
          .addRoute("fd7a::", 16)
          .addDnsServer("100.64.0.1")
          .establish();
      if (tun == null) { Log.e("zeroweft", "establish returned null"); return START_NOT_STICKY; }
      // Ownership of the fd moves to the Rust engine.
      String r = Native.start(dir, tun.detachFd());
      Log.i("zeroweft", "engine start: " + r);
    } catch (Exception e) {
      Log.e("zeroweft", "vpn start failed", e);
    }
    return START_STICKY;
  }
  public void onDestroy() {
    Log.i("zeroweft", "engine stop: " + Native.stop());
    super.onDestroy();
  }
  public void onRevoke() { stopSelf(); }
}
