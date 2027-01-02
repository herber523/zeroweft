# zeroweft Android

Open-source Android client sharing the desktop Rust engine. Design and
milestones: [`docs/android-spec.md`](../docs/android-spec.md).

## Layout

- `jni/` — Rust cdylib (`zeroweft-jni`): embedded engine over
  `zeroweft-core`/`zeroweft-net`/`zeroweft-tun`. JNI surface is
  string-in/string-out: `enroll`, `localInfo`, `start(dir, tunFd)`,
  `stop`, `status` (JSON snapshot).
- `app/` — Java app (native Views + Canvas mesh graph). Production UI
  target is Kotlin + Compose per spec; the Java UI already implements the
  spec's layout, node grading basics, and live status polling.

## How it works

1. Enroll: paste a `zw://e/...` link from `zw invite --enroll <name>`.
   The engine verifies the delegation, generates an identity, self-signs
   the delegated cert, and persists state in app-private storage.
2. Connect: `VpnService` builds the TUN (virtual IPv4/IPv6, mesh routes,
   DNS) and hands the fd to the engine via `detachFd()`.
3. The tunnel runs with DHT + Nostr discovery (network secret from the
   enrollment), STUN, peer relay, and a mobile power profile
   (keepalive 25 s, discovery 60 s).
4. UI polls `Native.status()` once per second and renders peers, paths
   (direct/relay/offline), rates, and latency.

## Building

    cargo ndk -t arm64-v8a build --release --manifest-path android/jni/Cargo.toml
    cp android/jni/target/aarch64-linux-android/release/libzeroweft_jni.so \
       android/app/lib/arm64-v8a/

Then package `android/app` with `aapt2`/`d8`/`apksigner` or Android Studio.

## Verified (tinydroid, 2027-01-02)

- Enroll with a real `zw invite --enroll` link: identity + virtual IP
  assigned, state persisted.
- Connect: VpnService permission flow, TUN established, engine started,
  status snapshot flowing (admin peer shown offline when not running).
- Whole process ~16 MB RSS under tinydroid's ARM64 translation.

## Not yet done

- Real-device validation (NAT/CGNAT/Doze/battery, TUN traffic from other
  apps) and a live handshake against a desktop node.
- QR enroll scanning, Keystore wrapping of persisted secrets, roster sync
  beyond the admin peer, exit-node UI, Kotlin/Compose rewrite, Play Store
  packaging and CI job.
