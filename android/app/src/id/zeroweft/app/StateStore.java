package id.zeroweft.app;
import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Persists engine state JSON wrapped with an Android Keystore AES-GCM key.
 *  The key never leaves the Keystore; on disk only iv+ciphertext (Base64).
 *  Migrates the pre-Keystore plaintext file on first read, then deletes it. */
public class StateStore {
  private static final String ALIAS = "zeroweft-state";
  private final File wrapped, legacy;
  public StateStore(Context c) {
    wrapped = new File(c.getFilesDir(), "zeroweft-state.enc");
    legacy = new File(c.getFilesDir(), "zeroweft-state.json");
  }
  private SecretKey key() throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);
    if (ks.containsAlias(ALIAS)) return (SecretKey) ks.getKey(ALIAS, null);
    KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
    g.init(new KeyGenParameterSpec.Builder(ALIAS,
        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256).build());
    return g.generateKey();
  }
  public void save(String stateJson) throws Exception {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, key());
    byte[] ct = c.doFinal(stateJson.getBytes(StandardCharsets.UTF_8));
    String blob = Base64.encodeToString(c.getIV(), Base64.NO_WRAP) + "."
        + Base64.encodeToString(ct, Base64.NO_WRAP);
    File tmp = new File(wrapped.getParent(), wrapped.getName() + ".tmp");
    try (FileOutputStream o = new FileOutputStream(tmp)) {
      o.write(blob.getBytes(StandardCharsets.UTF_8));
      o.getFD().sync();
    }
    tmp.setReadable(false, false); tmp.setReadable(true, true);
    tmp.setWritable(false, false); tmp.setWritable(true, true);
    if (!tmp.renameTo(wrapped)) throw new java.io.IOException("atomic rename failed");
    if (legacy.exists()) legacy.delete();
  }
  /** Returns plaintext state JSON, or "" when not enrolled. */
  public String load() {
    try {
      if (wrapped.exists()) {
        String blob = new String(readAll(wrapped), StandardCharsets.UTF_8);
        String[] parts = blob.split("\\.", 2);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(),
            new GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)));
        return new String(c.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)),
            StandardCharsets.UTF_8);
      }
      if (legacy.exists()) { // migrate plaintext -> wrapped, then delete
        String plain = new String(readAll(legacy), StandardCharsets.UTF_8);
        save(plain);
        return plain;
      }
    } catch (Exception e) { /* fall through: treat as not enrolled */ }
    return "";
  }
  private byte[] readAll(File f) throws Exception {
    try (FileInputStream i = new FileInputStream(f)) {
      ByteArrayOutputStream b = new ByteArrayOutputStream();
      byte[] buf = new byte[4096]; int n;
      while ((n = i.read(buf)) > 0) b.write(buf, 0, n);
      return b.toByteArray();
    }
  }
}
