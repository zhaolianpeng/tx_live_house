# Android 客户端（APK）

## 产物

| 项 | 值 |
|---|---|
| 文件 | `dist/live-platform.apk` |
| 包名 | `com.liveplatform.app` |
| 版本 | `1.4.0` (versionCode 5) |
| 兼容 | `minSdk 24`（Android 7.0+）/ `targetSdk 34` |
| 签名 | debug keystore，APK Signature Scheme v2 + v3（已通过 `apksigner verify`） |
| 体积 | 约 29 KB |

**形态**：轻量 WebView 容器，加载已部署的合规平台 Web 应用。所有业务逻辑、鉴权、风控、内容抽检与审计均由服务端网关执行，客户端不另设业务分支，也不内联任何业务数据。登录凭证存于 WebView 的 `localStorage`（同源，不跨端共享）。

### 启动端选择（v1.1 新增）

顶栏「端：自动」可在三种启动入口间切换，并持久化到 `SharedPreferences`：

| 选项 | 初始路由 | 行为 |
|---|---|---|
| 自动（按登录角色） | `/` | Web 端按 JWT 角色自动分流到用户端 / 主播端 / 管理端工作台 |
| 用户端工作台 | `#/user` | 直接打开用户端，浏览已开播主播并付费邀请连麦 |
| 主播端工作台 | `#/host` | 直接打开主播端，主动开播、接麦 / 拒麦 |

⚠️ **启动端只是 WebView 的初始路由，不是权限开关**。角色以登录账号的 JWT 为准，网关 `requiredRole` 与 `session-svc` 的 `requireRole` 双重强校验：普通用户切到主播端也看不到可用的开播接口，强行调用会返回 403；主播端也无法付费邀请。连麦后是否开启本地摄像头只由用户本人在连线页显式选择。

### v1.4 / P0 页面能力（跟随 Web 端）

容器内页面已支持：**WebSocket 长连信令**（断线自动降级 HTTP 轮询）、**通话自检与 QoS 面板**（设备权限、ICE/TURN 候选、码率 / 丢包 / RTT 采样）、**呼叫 / 未接 / 爽约与补偿查询**、**知情同意书 / 课前资料 / 服务小结**；并保留 v1.3 的预约与可服务时段、服务大厅搜索排序收藏、账户中心数据导出、举报进度与申诉复核，以及 v1.2 的跨端 WebRTC 连麦、文字消息拦截、评价审核、主播入驻与开播巡查。这些能力均由服务端执行，APK 本身无需升级即可随 Web 静态资源更新；本版本号仅用于标识随本次功能迭代重新签名的容器包。

⚠️ 跨端连麦依赖浏览器 `RTCPeerConnection` 与 `getUserMedia`，Android WebView 下 **需要 HTTPS 安全上下文**；HTTP 明文地址仅可用于演示非媒体功能。TURN 中继需由部署侧提供并配置 `TURN_URL`，`APP_ENV=production` 缺失该配置会拒绝启动。

## 构建

要求：Android SDK（platform android-34、build-tools 34.0.0）+ JDK 17。无需 Gradle / Android Studio / 网络依赖。

```bash
cd live-platform/android
./build.sh                                   # 自动探测构建机 LAN IP 作为默认后端地址
DEFAULT_SERVER_URL=https://example.com ./build.sh   # 或显式指定线上地址
```

脚本依次执行：`aapt2 compile` → `aapt2 link`（生成 R.java）→ `javac` → `d8` → 组装 `classes.dex` → `zipalign` → `apksigner` 签名与校验。构建脚本显式过滤 macOS 卷自动生成的 `._*` AppleDouble 元数据文件，避免污染资源与源码输入。

## 安装与配置

```bash
adb install -r dist/live-platform.apk
```

首次启动会弹出「后端服务地址」输入框：

- **真机**：与构建机同一局域网时，默认已填 `http://192.168.80.223:18080`；若后端部署在别处，改为对应 IP 或域名。
- **Android 模拟器**：改为 `http://10.0.2.2:18080`。
- 顶栏「服务器」可随时重配，「刷新」重载页面，「端」切换启动工作台；连接失败时会提示重试或重新配置。

服务端需监听 `0.0.0.0:18080`（本项目网关默认即为 `:18080`），且手机到该地址网络可达。

## 权限（最小必要）

| 权限 | 用途 |
|---|---|
| `INTERNET` / `ACCESS_NETWORK_STATE` | 加载页面与调用 `/api/v1/*` |
| `CAMERA` / `RECORD_AUDIO` / `MODIFY_AUDIO_SETTINGS` | 一对一连线的本地媒体采集 |

WebView 的 `onPermissionRequest` 只放行 `RESOURCE_VIDEO_CAPTURE` / `RESOURCE_AUDIO_CAPTURE`，其余一律拒绝；未获得运行时权限时直接 deny。摄像头与麦克风均为可选硬件特性（`required=false`）。

## 已知限制

1. **HTTP 明文仅限演示**：`network_security_config.xml` 允许明文流量，供内网直连后端。正式发布必须改为受信任 HTTPS 并移除 `cleartextTrafficPermitted`。
2. **媒体预览需安全上下文**：Android WebView 下 `getUserMedia` 要求 HTTPS（或 localhost）。HTTP 地址可正常使用登录、服务大厅、订单、账单、审核工作台等全部业务功能，但摄像头/麦克风预览会失败；部署 HTTPS 后自动可用。
3. **debug 签名不可上架**：发布需正式签名密钥、应用加固、版本管理与渠道包。
4. **非原生 UI**：不含原生推送、离线缓存、深链与生物识别；页面能力跟随 Web 端迭代。

## 正式发布前必须补齐

- HTTPS 证书与网络安全配置收紧；服务端开启 TLS，密钥由 KMS 管理。
- 应用签名密钥托管、包名与版本号规划、应用加固与隐私政策、权限用途说明。
- 与 Web 端一致的资质：ICP、网络文化经营许可、视听节目许可（按业务形态确认）、公安网备、等保测评、个人信息保护影响评估。
- 应用商店审核材料，含内容审核机制与未成年人保护说明。

## 合规边界

与 Web 端完全一致：不含私密陪伴/挑逗类目、赌博或抽奖、虚拟币充值与提现、邀请返现、多级佣金、充值排行榜、可回放私密录屏或「检测但不封禁」的巡查策略。详见 `../docs/compliance.md`。
