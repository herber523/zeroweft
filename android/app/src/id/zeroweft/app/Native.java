package id.zeroweft.app;
public class Native {
  static { System.loadLibrary("zeroweft_jni"); }
  public static native String enroll(String uri, String dir);
  public static native String localInfo(String dir);
  public static native String start(String dir, int tunFd);
  public static native String stop();
  public static native String status();
}
