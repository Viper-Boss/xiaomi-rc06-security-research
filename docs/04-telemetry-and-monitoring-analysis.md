# 小米 BE7000 / RC06 固件（1.1.38）监控与上报组件分析

> 分析日期：2026-11-29
> 方法：**纯本地静态分析**，对象为此前从官方 `miwifi_rc06_firmware_65d1d_1.1.38.bin` 拆出的完整根文件系统
> （`rc06_fw/out/fs`）。**全程未连接、未操作任何路由器**。
> 背景：B 站视频《小米路由器在记你家网址》(BV1D117zeEA3) 提到小米路由器系统包内有上传组件，
> 本报告用固件实证核对：到底有哪些组件具备"监控/采集/上传"能力，哪些真的会记网址并往外传。

---

## 0. 结论速览

固件里确实存在一套完整、自动运行的**统计点（stat_points）上报体系**，会把设备状态、日志、
统计信息加密后上传到 `api.miwifi.com`。同时存在**两套 DPI/URL 检测框架**（antiy / haohan），
其中 antiy 明确带 `--check-url`、`AVLM_GetUrlDetectLogInfo`、`#URLDET`/`#SPURL` 等 URL 检测日志能力。

需要分层看，避免危言耸听：

| 能力 | 组件 | 是否默认启用 | 是否记录网址 | 是否外传 |
|---|---|---|---|---|
| 统计点上传统（设备状态/日志） | stat_points + sp_upload | **是**（cron 每 5 分钟/每小时/触发） | 一般不记 URL，但**有 privacy.log / web.log 通道** | **是** → api.miwifi.com |
| **内核 URL 抓包日志** | `miwifi-xthostlog.ko` + `milog` + `sec_risk_web` | 框架在，**milog `enable=0` 默认关** | **实锤**：内核直接把 `{mac, dstmac, url}` 打成 JSON | 写 syslog-ng（本地），外传开关默认关 |
| URL 检测日志（记网址） | antiy (`liburl_antiy.so`) | 框架在，**策略 `enable=0` 默认关** | **具备能力**（URLDET/SPURL、短链展开） | 检测日志生成，外传通道存在但本次未找到直接把 URL 打包上传的实锤 |
| 域名识别 | `miwifi-dname-ident` + `libdpi_miwifi.so` (nDPI) | `version=0` **默认关** | 识别访问域名（DPI 特征提取） | 本地 ubus/netlink，外传未坐实 |
| 应用识别 DPI | haohan (`libdpi_haohan.so`) | `version=0` **默认关** | 识别应用类型，不针对 URL | 否（本地 QoS/识别用） |
| 日志上传 | syslog_upload.lua / logupload.lua | 按需（Fate/Z 混淆，未能静态确认） | 可能含 URL（取决于日志内容） | 有上传通道 |
| 诊断日志打包 | log_collection.sh | 按需 | 打包 syslog/配置，可能含 URL | 打包到 /tmp/log.tar.gz（本地，供手动上传） |

**一句话**：视频说的"上传组件"是真实存在的（stat_points 体系），"记网址"的技术能力不仅存在，
而且在**内核层就有实锤**——`miwifi-xthostlog.ko` 会把 `{mac, dstmac, url}` 直接打成 JSON 日志
（第 2.0 节）。但从固件默认配置看，这几条 URL 链路的开关（`milog.enable=0`、`antiy_url_policy.enable=0`、
`miwifi_dname_ident.version=0`）**全部处于关闭状态**。能确认自动外传的是**设备状态与日志类统计点**；
"逐个访问网址被默认自动上传"——**本次固件静态分析未能坐实**，但能力齐备、开关可被云端/App 打开。

---

## 1. 上传统一出口：stat_points（统计点体系）

这是整个上报体系的核心，包 `stat_points 2.3-1.3`（`Section: data`）。

### 1.1 服务器清单（固件内 `/etc/config/miwifi`）

```
config miwifi 'server'
    option API    api.miwifi.com      ← 统计点上传目标
    option LOG    log.miwifi.com      ← 日志上传目标
    option S      s.miwifi.com
    option APP    app.miwifi.com
    option STUN   stun.miwifi.com
    option BROKER broker.miwifi.com   ← MQTT 消息代理
```

### 1.2 上传链路（已实证）

```
/etc/sp_lib/colls/*.sh  （各类采集脚本，见下）
        ↓ 写入日志
/tmp/stat_points/{web.log, rom.log, privacy.log, pri_rom.log}
        ↓ sp_check.sh 检查触发条件（>8KB / 每小时 / instant / 强制）
        ↓ sp_file.lua 汇总成 stat_points.json
        ↓ gzip
        ↓ sp_upload -f stat_points.json.gz
        ↓ RSA 公钥加密 + AES 加密 + base64 + 签名
        ↓ POST https://api.miwifi.com/action/v2/c/<path>?_token=...&payload=...&signature=...
```

定时触发链（`/etc/crontabs/root` 原文，本次全盘扫描补全）：

```sh
*/5 * * * * command -v sp_check.sh >/dev/null && sp_check.sh          # 统计点检查，每 5 分钟
*/2 * * * * command -v logrotate >/dev/null && logrotate /etc/logrotate.conf
* * * * * run-parts -a 1min /etc/periodic                              # → 01_st_coll 采集
*/10 * * * * run-parts -a 10min /etc/periodic
3 * * * * run-parts -a hourly /etc/periodic                            # → 采集
6 1 * * * run-parts -a daily /etc/periodic                             # → 99_st_conv 转存 pri_rom.log
```

其中 `/etc/periodic/01_st_coll` 遍历 `/etc/sp_lib/colls/*.sh` 做采集，`99_st_conv` 把 daily 数据
转存到 `/tmp/stat_points/pri_rom.log`。

`sp_check.sh` 关键代码（原文）：

```sh
readonly LOG_FILES="$WORK_DIR/web.log $WORK_DIR/rom.log $WORK_DIR/privacy.log $WORK_DIR/pri_rom.log"
readonly INSTANT_KW="stat_points_instant"
readonly PROC_NAME="sp_check"
dPeriod=3550   # 约每小时，预留上传
```

注意 **`privacy.log` 和 `pri_rom.log`** 这两个日志文件名——固件自己都把它们命名为"隐私日志"。

`sp_upload`（ELF aarch64，静态分析出的字符串）里的上传 API：

```
/sbin/uci get miwifi.server.API
https://%s/action/v2/c/%s
POST&/action/v2/c/%s&_token=%s&payload=%s&%s
_nonce=%s&_token=%s&signature=%s&payload=%s
messaging.deviceInfo.DEVICE_ID
-----BEGIN PUBLIC KEY----- ... RSA 2048 公钥（内置）
```

加密用 mbedtls（AES + RSA + SHA1 + base64），设备标识 `DEVICE_ID` 随 payload 上传。**这条链路是确认会自动外传的。**

### 1.3 采集了哪些数据（`/etc/sp_lib/colls/`）

全部是本地采集脚本，按小时/每天频率：

- 网络：`net.wan.proto_daily`、`net.wan.conn.peak_10min`、`net.multiwan.info_daily`、`net.lan.port.up.cnt_daily`、`net.iptv.switch_daily`
- WiFi：`wlan.ch.usage_hourly`、`wlan.cli.band_hourly`、`wlan.cli.proto_hourly`、`wlan.cli.signal_hourly`
- Mesh：`mesh.bh.rate_hourly`、`mesh.bh.rssi_hourly`、`mesh.re.cnt_daily`
- 系统：`sys.cpu_hourly`、`sys.mem_hourly`、`sys.thermal.data_10min`、`sys.ver_daily`、`sys.mode_daily`、`sys.sche.reboot_daily`
- 存储：`storage.disk.info_daily`、`storage.docker.switch_daily`、`storage.samba.switch_daily`、`storage.swap.switch_daily`

**这些采集项本身是设备遥测（CPU/内存/网口/WiFi/版本），不含用户访问的网址。**
但日志通道里的 `web.log` / `privacy.log` 具体写入什么，是混淆的 Lua（`sp_file.lua` / `XQStatPoints.lua`），
本次静态分析未能反编译确认其内容。

---

## 2. "记网址"的技术能力：从内核到用户态的完整链条

这是与视频标题最直接相关的部分。**本次全盘扫描（第二轮）发现了比首轮更硬的证据**：
小米在**内核模块层**就实现了"MAC + 访问 URL"的抓取，不只是用户态能力。

三套用户态 DPI/URL 组件（antiy / haohan / dname-ident）共用一套底层引擎：
`libdpi_miwifi.so` 封装开源 **nDPI 4.8**（`libndpi.so.4.8.0`，字符串可见 `ndpi_detection_process_packet`
等调用），通过 `nfnlq_userland` 的 netlink queue 把 TCP 流量导给用户态做协议/域名识别。
`miwifi-dname-ident` 用 `miwifi-xthostset` 打 mark `0x20`，是专门做域名识别的扩展。

### 2.0 内核级实锤：`miwifi-xthostlog.ko` + `milog`（第二轮新发现）

**内核模块 `lib/modules/5.4.164/miwifi-xthostlog.ko` 中的格式字符串（原文）：**

```
%hhu{%s"mac": "%pM", "dstmac": "%pM","url": "%s"}
pktinspect_parse_url
alias=ipt_miwifi_xthostlog / alias=ip6t_miwifi_xthostlog
depends=x_tables,miwifi-xthostset
vermagic=5.4.164 SMP preempt mod_unload aarch64
```

这是一个 iptables 扩展匹配模块：内核在 `netfilter` 挂钩点直接解析数据包里的 URL
（`pktinspect_parse_url`），然后把**源 MAC、目的 MAC、URL** 拼成 JSON 交给日志系统。
这是"记网址"最直接、最底层的固件证据——不需要反编译，字符串本身就是格式定义。

**日志如何被消费（`/etc/config/milog` 原文）：**

```
config milog 'global'
        option enable '0'                    ← 总开关：默认关闭

config tag 'sec_risk_web'
        option check 'k_risk_web'

config check 'k_risk_web'
        option mac 'String'
        option url 'String'                  ← 明确声明 URL 字段
        option type 'String'
```

`milog.sh` 的处理逻辑（明文 ash 脚本）：

```sh
if ! uci -q get milog.global.enable | grep -sqw 1; then
        exit 0                               # enable=0 时直接不记录
fi
...
logger -p "local7.$gLvl" -t "milog" "$gMsg"  # 开启后写 syslog-ng
```

**依赖闭合**：`antiy-url-firewall.control` 的 `Depends` 里明确包含 `miwifi-xthostlog` 和
`nfnlq-extension`，说明 antiy 的 URL 防火墙就是靠这个内核模块抓 URL 的。

**结论（分层，不夸大）**：
- 内核确实具备、且默认编译进固件了"按 MAC 记录 URL"的能力——**实锤**；
- 但日志开关 `milog.global.enable=0`，`sec_risk_web`（含 url 字段）这条 tag 默认不产出——**默认关**；
- 日志写 syslog-ng（本地 `/tmp/messages` 等），**是否再被 stat_points/logupload 外传**——
  静态未坐实（syslog-ng 配置里只有本地 file destination，无远程 destination）。

### 2.1 antiy（`usr/sbin/antiy_url_firewall` + `usr/lib/liburl_antiy.so` + `usr/lib/libdpi_antiy.so`）

**能记录网址的证据（静态字符串）：**

```
--check-url                        （内核 iptables 匹配参数，检查 URL）
AVLM_Match_URLEx
AVLM_GetUrlDetectLogInfo           ← 获取 URL 检测日志
AVLM_Load_URL / AVLM_UnLoad_URL    ← 加载 URL 特征库
#URLDET                            ← URL 检测日志标记
#SPURL                             ← 可疑 URL 标记
#URLDET;%x;
(https?:\/\/)?([0-9a-zA-Z\.-]+)\.([a-z\.]{2,16})([\/\w \.-]*)*\/?[a-zA-Z0-9./&#\?%=_]+   ← URL 正则
t.cn / url.cn / dwz.cn             ← 短链展开（意味着会跟进解析用户访问的短链接）
http:// / https:// / HEAD / GET / POST 构造
```

内核侧配合（`etc/init.d/antiy_dpi`）：把 TCP 流量打 mark `0x20`，交给 `libdpi_antiy.so` 做用户态 URL 检查：

```
-m miwifi-connantiy --check-url
```

URL 日志分类（`antiy_url_firewall` 字符串）：
`antiy_log_v4` / `antiy_log_v6`（记录）、`antiy_reject_v4/v6`（拦截）、
`antiy_whitelist` / `antiy_blacklist_v4/v6`，以及特征库 `etc/antiy/*.avl`（`b_url_tag.avl`、`tag.avl` 等）。

**关键限定条件**（避免误判）：

- `etc/config/antiy_url_policy` 中 **`option enable '0'`、`option auto_update '1'`** —— 策略主开关默认关闭。
- `init.d/antiy-url-fw` 的 `start_service()` 在普通模式下只调用 `antiy_url_firewall clean`（清理），
  只有 `NETMODE=whc_cap`（Mesh 主节点）才直接启动 —— 本固件默认配置下不主动跑 URL 策略。
- 也就是说：**具备记网址的能力，但默认配置是关闭的。** 是否存在其他路径激活（云端下发策略、
  米家 App 开启"上网防护"等），静态固件无法确认。

### 2.2 haohan（`usr/lib/libdpi_haohan.so` + `usr/lib/liburl_haohan` 相关）

- `init.d/haohan_dpi` 里 `version=0`，默认关闭。
- 字符串指向 `libsniper.so`、`/etc/mipctl/Sniper.klp`、`app_class`、`app_list` —— 这是**应用识别/业务分类**
  （如视频、游戏、下载），服务于 QoS/智能加速，不是记录具体网址。
- 结论：**应用类型识别，非网址记录，且默认关闭。**

### 2.2b miwifi-dname-ident（域名识别，第二轮新发现）

`etc/init.d/miwifi-dname-ident` + `usr/lib/libmiwifi_dname_ident.so`：

- 名字直译就是"域名识别"（dname = domain name）。
- init 脚本向 `nfnlq_userland` 注册扩展，路径 `/usr/lib/libmiwifi_dname_ident.so`，
  用 `-m miwifi-xthostset --need-check` + `-p tcp` 把新 TCP 连接打 mark `0x20/0x20` 导给用户态。
- so 本体依赖 `libdpi_miwifi.so`（nDPI），通过 ubus/uloop 异步回调处理。
- 初值 `version=0`（脚本里 `uci get ... != "0"` 才注册，首次会把 version 设为 0 并 flush 配置），
  即**默认不激活**。
- 用途推断：识别局域网设备访问了什么域名（配合 hostset）。是否把域名上报——静态未坐实。

### 2.3 sawf（QoS 业务分类 + 网络遥测）

- `sawf/def_service_classes.json` / `service_classes.json`：AR_VR、Gaming、Interactive_Video 等
  业务类别的带宽/时延参数 —— 典型 QoS 分类，与网址无关。
- `sawf/telemetry/{config,sla,sla_detect}.json`：SLA（服务等级）遥测配置 —— 网络质量指标，非用户隐私。
- 结论：**不是监控用户上网内容的组件。**

---

## 3. 日志上传通道（可能间接带 URL）

### 3.1 syslog 上传（Fate/Z 混淆，无法静态确认内容）

- `usr/sbin/syslog_upload.lua`、`usr/sbin/logupload.lua` —— 文件头是 `1b 46 61 74 65 2f 5a`
  即小米的 **Fate/Z 混淆 Lua 字节码**，`strings` 看不到任何可读字符串。
- 本次分析环境无法反编译（需要 `xqluac` + `unluac_miwifi` 工具链），**不能确认它们上传哪些日志字段**。
- 但结合 `miwifi.server.LOG = log.miwifi.com` 和 stat_points 的 `privacy.log/web.log` 通道，
  存在"日志（可能含访问记录）被上传"的可能性。**这是推断，不是固件静态证据能坐实的事实。**

### 3.2 诊断日志打包（`usr/sbin/log_collection.sh`，明文脚本，可完全确认）

```sh
readonly DIAG_ZIP_FILE=/tmp/log.tar.gz
readonly DIAG_CFG_SRC=/etc/diag_info/cfg
readonly DIAG_LOG_SRC=/etc/diag_info/log
...
get_cfg   # 脱敏后的 /etc/config 快照（sed 过滤）
get_stat  # 执行 /etc/diag_info/stat/*.sh 收集状态
get_log   # 软链各种日志文件
get_tmp
tar -hczf "$DIAG_ZIP_FILE" -C /var/diag_info ./
```

打包到 `/tmp/log.tar.gz`，**本地保存**，供用户/客服手动提交诊断时上传，不是后台自动外传。

### 3.3 miwifi-logd（`usr/sbin/miwifi-logd`）

- 依赖 sqlite3 / ubus，包描述 `TODO`（小米自己没写说明）。
- 本地日志服务（写 sqlite 数据库），是否联网上传，静态未能确认。

---

## 4. 消息代理（设备↔云端双向通道）

`usr/bin/messagingagent` + `etc/init.d/messagingagent.sh` + `etc/init.d/xq_info_sync_mqtt`：

- 字符串证据：`ma_async_http_submit`、`ma_report_events`、`ma_get_broker_server`、
  `ma_mqtt_start`、`ma_get_api_server`、`ma_decrypt_device_data`、`ma_hmac_sha1`，
  依赖 libcurl + mosquitto（MQTT）。
- 服务器 `broker.miwifi.com`（MQTT）+ `api.miwifi.com`（HTTP），带 HMAC-SHA1 签名和加密。
- 这是设备与米家云之间的**通用消息通道**，用于绑定状态、设备信息同步（`DEVICE_ID`）、事件上报。
- 是否承载 URL 类数据，静态无法确认；但它具备把任意事件上报到云端的能力。

---

## 5. 汇总清单（按"监控功能"可疑度排序）

| # | 组件 | 路径 | 监控/采集内容 | 默认状态 | 外传目标 | 证据强度 |
|---|---|---|---|---|---|---|
| 1 | **stat_points + sp_upload** | `/usr/sbin/sp_check.sh`、`sp_file.lua`、`sp_upload`、`/etc/periodic/*` | 设备状态、日志（privacy.log/web.log/pri_rom.log）、统计点 | **启用**（cron 每 5min/1h/触发） | api.miwifi.com（RSA+AES 加密） | **实锤**（明文脚本+二进制字符串） |
| 2 | **miwifi-xthostlog 内核 URL 抓包** | `lib/modules/5.4.164/miwifi-xthostlog.ko` | **内核直接记 `{mac, dstmac, url}` JSON** | 模块随固件；日志开关 milog `enable=0`（默认关） | syslog-ng 本地；外传未坐实 | **内核格式串实锤（最强证据）** |
| 3 | **antiy URL 检测** | `antiy_url_firewall`、`liburl_antiy.so`、`libdpi_antiy.so` | **用户访问的 URL**（URLDET/SPURL、短链展开、URL 特征库） | enable=0（默认关） | 检测日志本地生成；外传路径未坐实 | **能力实锤，启用状态需实测** |
| 4 | **miwifi-dname-ident（域名识别）** | `init.d/miwifi-dname-ident`、`libmiwifi_dname_ident.so`、`libdpi_miwifi.so`(nDPI) | 识别访问域名 | version=0（默认关） | ubus/netlink 本地；外传未坐实 | 实锤（init 脚本+依赖） |
| 5 | messagingagent / thrifttunnel | `/usr/bin/messagingagent`、`thrifttunnel` | 设备事件、设备 ID、绑定状态（MQTT Thrift） | 启用 | broker.miwifi.com / api.miwifi.com | 通道实锤，内容未坐实 |
| 6 | syslog_upload / logupload | `/usr/sbin/*.lua` | 系统日志（可能含 URL，取决于日志内容） | 未确认 | log.miwifi.com | **Fate/Z 混淆，无法静态确认** |
| 7 | miwifi-logd | `/usr/sbin/miwifi-logd` | 本地 sqlite 日志 | 启用 | 未确认 | 包描述 TODO |
| 8 | datacenter / indexservice / shareUpdate | `/usr/sbin/datacenter` 等 | 存储设备/共享/MAC 登录态、媒体索引（sqlite） | 启用 | 本地为主；读 miwifi.server.API | 实锤（字符串），外传未坐实 |
| 9 | haohan DPI | `libdpi_haohan.so`、`libsniper.so` | 应用类型识别（非网址） | version=0（默认关） | 无 | 实锤（QoS 用途） |
| 10 | sawf telemetry | `/sawf/telemetry/*.json` | 网络 SLA 质量指标 | 启用 | 未确认 | 实锤（QoS 遥测） |
| 11 | log_collection.sh | `/usr/sbin/log_collection.sh` | 诊断日志打包 | 按需 | 本地 /tmp/log.tar.gz | 实锤（明文脚本） |
| 12 | iotrelay / topomon / wifitelemetry / trafficd | `/usr/sbin/*` | IoT 中继、Mesh 拓扑、WiFi 统计、流量记账 | 按需/启用 | 本地 + matool API | 实锤（非 URL 监控） |

---

## 6. 边界声明与后续建议

**已验证的事实**（固件静态证据）：
- 内核模块 `miwifi-xthostlog.ko` 内有 `{"mac": "%pM", "dstmac": "%pM", "url": "%s"}` 格式串，
  antiy 包明确依赖它；`milog` 配置里 `sec_risk_web` 检查项含 `url` 字段——**内核级"按 MAC 记 URL"能力是实锤**；
- stat_points 会自动加密上传设备状态与日志到 api.miwifi.com，且存在 `privacy.log`/`web.log`/`pri_rom.log` 日志通道；
- antiy 框架具备完整的 URL 检测/记录能力（URLDET/SPURL、短链展开、URL 特征库）；
- 三套 DPI 共用 nDPI 4.8 引擎；`miwifi-dname-ident` 做域名识别；
- 服务器清单、加密方式、上传 API 路径全部可从固件实证。

**默认开关（固件初值，均为关闭）**：`milog.global.enable=0`、`antiy_url_policy.enable=0`、
`haohan_dpi.version=0`、`miwifi_dname_ident.version=0`。即这些 URL/域名监控能力虽已编入固件，
但开箱默认不激活；能否被云端策略或米家 App 远程打开——静态固件无法确认。

**推断 / 未能确认的部分**：
- `antiy_url_policy` 默认 `enable=0`，但云端下发策略或 App 开启防护后是否会启用并上传 URL——静态无法确认；
- Fate/Z 混淆的 `syslog_upload.lua`/`logupload.lua` 具体上传哪些字段——未反编译；
- 是否"逐个访问网址被自动上传"——**本次固件静态分析未能坐实**。

**如果要进一步确认**（需要反编译工具链，仍可纯离线）：
1. 拉 `xqluac` + `unluac_miwifi` 反编译 `syslog_upload.lua`、`logupload.lua`、`sp_file.lua`、`XQStatPoints.lua`；
2. 用 Ghidra/IDA 分析 `liburl_antiy.so` 的 `AVLM_GetUrlDetectLogInfo` 调用者，看 URL 日志写到哪里、是否被 stat_points 读取；
3. 在已取得 root 的设备上只读观察 `/tmp/stat_points/*.log` 的实际内容、
   `sp_upload` 的调用参数、以及 `/etc/config/antiy_url_policy` 是否被云端改写——这是确认"到底记了什么"的最直接方式，
   本报告阶段未执行。
