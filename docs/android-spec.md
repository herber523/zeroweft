# zeroweft Android App 開發 Spec

版本：v0.1（2027-01-02）
狀態：原型已驗證（tinydroid 上 UI → VpnService/TUN → Rust core handshake 全通），本 spec 為正式開發依據。

## 1. 目標與範圍

- Android app 是 zeroweft 的開源客戶端，與桌面 CLI 共用同一 Rust 引擎。
- 同 repo：`android/` 目錄（Kotlin app + JNI crate），APK 附在桌面同一個 GitHub Release。
- 第一版範圍：enroll 加入網路、連線/中斷、mesh 圖、節點狀態、即時速率。不做：exit node 設定 UI、ACL 編輯、admin 功能（發 invite/kick 留桌面與 SaaS dashboard）。

## 2. 已驗證事實（原型實測）

- VpnService 建立 TUN（100.64.0.2/32、route 100.64.0.0/10、DNS）正常，權限對話框流程正常。
- zeroweft-core 編 arm64 cdylib 368KB（含 ML-KEM-768、Ed25519、BLAKE3），JNI 載入正常。
- 兩個 SessionEngine 在 app 內完成 X25519 + ML-KEM-768 hybrid handshake（~7–12ms 含轉譯），HS_INIT 1400B/2 chunks、HS_RESP 1251B/2 chunks，雙向加密資料與 replay 防護正確。
- 交叉編譯注意：blake3 NEON C code 需要 NDK headers，正式開發用 Android NDK（cargo-ndk）無此問題。

## 3. 架構

### 3.1 Core 抽離（前置工作）
- zeroweft-net 的 Tunnel 抽成可嵌入 API，支援外部 TUN fd 注入：
  - 桌面：自己開 TUN（現行為）。
  - Android：VpnService.Builder.establish() 給 ParcelFileDescriptor，fd 傳入引擎。
- CLI 與 app 共用同一引擎，禁止複製協議邏輯。

### 3.2 JNI 邊界（最小化）
只暴露三件事，UI 不碰協議細節：
- `start(configJson: String, tunFd: Int): Result`
- `stop()`
- status callback：每秒推送一次快照（節點、路徑、速率、延遲）。

### 3.3 狀態模型
- Rust 端維護 PeerTable 快照（沿用既有 watch snapshot 機制）。
- JNI 序列化為 JSON 給 Kotlin，UI 純渲染。
- 快照欄位：本機 node_id/虛擬 IP、peer 列表（name、虛擬 IP、狀態 online/offline、路徑 direct/relay+via、延遲 ms、即時 ↑↓ bps、累計 bytes）、總速率、連線狀態。
- 速率統計用既有 atomic counters，不新增熱路徑成本。

### 3.4 Enroll & Relay Discovery (v0.9.2)
- QR 掃描（CameraX）＋貼上 `zw://` 連結。
- Blob 解析與 claim 在 Rust core，UI 只傳字串；`zw://e/` 邀請連結可攜帶管理員 blind-relay URL 尾端欄位，enroll 時持久化，讓 CGNAT 裝置開箱即具備中繼備援。
- 加入後 identity、roster 與 BLAKE3 作用域的 `RelayListCache`（`relay_list.json`）持久化於 app 私有目錄，私鑰用 Android Keystore 包裹加密。
- `android/jni/src/engine.rs` 將 `network_secret` 傳入 `TunnelConfig`，支援解密並套用管理員簽章的 `ZWRL1` 多 relay 清單（DHT/Nostr 雙通道、round-robin 容錯與 10s 連線逾時）。

### 3.5 電量
- 手機版 keepalive / discovery 頻率獨立 config，與桌面分開。
- Doze 模式下降頻；UI 背景時暫停動畫與 status 推送。
- Mesh 圖動畫上限 30fps。

## 4. UI 設計

### 4.1 核心概念
Mesh 本身就是 UI。打開 app 看到你的網：中央這台手機、周圍 peer 節點、連線表示路徑。狀態看圖就懂，不用讀字。呼應品牌「沒有中心。整張網。」——圖中真的沒有中心節點。

### 4.2 單頁佈局
```
zeroweft                    ⚙
      ◉───◉
     ╱ ╲ ╱ ╲      ← mesh 圖（節點可點）
    ◉───◉- -◉
┌─────────────────┐
│ ● 已連線  5 節點 │  ← 狀態卡
│ ↓ 42.3  ↑ 8.1 Mbps│  ← 即時速率大字
│ ▁▂▅▇▅▃▂ 流量圖  │  ← 最近 60 秒折線
│ 3 直連 · 1 relay │  ← 路徑摘要 + 延遲
└─────────────────┘
[      中斷       ]  ← 膠囊按鈕
沒有中心。整張網。
```

### 4.3 狀態語言
- 未連線：節點全暗、連線消失，按鈕藍色「連線」。
- 連線中：節點依 handshake 完成順序逐一點亮（真實事件，非假動畫）。
- 已連線：節點呼吸光暈緩慢脈動；封包小點沿連線流動，速度映射真實速率，沒流量就靜止，不造假。
- 路徑：直連實線、relay 虛線＋標記中繼、離線節點灰色保留位置、exit node 特殊標記。
- 未加入網路：按鈕變「加入網路」，進 enroll 流程。

### 4.4 互動
- 點節點：狀態卡切換為該 peer（名稱、虛擬 IP、路徑、延遲、即時速率、累計流量）。
- 點空白處：回到自己。
- 新節點加入/離開：淡入淡出＋狀態卡短暫提示。

### 4.5 節點數量分級
- ≤8：全圖顯示，節點都有名字。
- 9–30：圖只畫與我有關的連線（我＋直連 peer＋relay 路徑），peer 間連線不畫；名字只顯示選中/重要節點；離線聚合為「+N 離線」。
- 30+：圖退化為背景氛圍（節點雲、無標籤），主角換可搜尋列表（依狀態/流量排序），點列表項在圖上高亮。
- 原則：圖只回答「我跟誰連、怎麼連」，不畫全網拓撲（那是 admin dashboard 的事）；名字是稀缺資源，只給直連、exit、最近有流量的節點。

### 4.6 視覺
- 深藍黑底 #070B16、卡片 #101828、節點藍光暈 #3B82F6、已連線綠 #4ADE80、未連線橘 #FFB454。
- 文案廣告式短句，繁體中文自然口語：「去中心化網路來了」「沒有中心。整張網。」「側錄了，也解不開。」
- 不要卡片堆疊、不要設定齒輪佔版面（右上角小圖示）。
- 正式 UI：Kotlin + Jetpack Compose，mesh 圖用 Canvas 自訂繪製。

## 5. Repo 與 CI

```
zeroweft/
  crates/          # 現有桌面
  android/
    app/           # Kotlin Compose app
    jni/           # Rust cdylib，依賴 crates/zeroweft-net
  ios/             # 之後
```
- CI 新增 Android job：NDK 交叉編譯 + APK 打包，不擋桌面 release。
- APK 附 GitHub Release；上架 Google Play 另行申報 VPN 類別，初期 sideload。

## 6. 里程碑

1. M1 Core 抽離：外部 TUN fd 注入，桌面 CLI 改用新 API 且行為不變（既有測試全綠）。
2. M2 JNI + 最小 app：enroll 貼連結、連線/中斷、狀態卡（無 mesh 圖），真機 ping 通 mesh peer。
3. M3 Mesh 圖 UI：本 spec 第 4 節全量，含節點分級與點選。
4. M4 QR enroll、電量調校（Doze 行為實測）、release APK 附掛。

## 7. 驗證要求

- 每里程碑真機驗證（模擬器測不準 NAT/CGNAT/Doze/電量）。
- Dogfooding：手機熱點/CGNAT + 桌面 + VPS 三節點，收集 direct 成功率、relay 使用率、ICE upgrade、recovery 數據（events.jsonl）。
- 安全：私鑰 Keystore 包裹、enroll blob 用後即棄、UI 不顯示私鑰與 network_secret。
