package id.zeroweft.app;
public class Native {
  static { System.loadLibrary("zeroweft_jni"); }
  /** Returns state JSON (contains secrets) for StateStore to wrap, or "error: ...". */
  public static native String enroll(String uri);
  public static native String localInfo(String stateJson);
  public static native String start(String stateJson, String cacheDir, int tunFd);
  public static native String stop();
  public static native String status();
}
