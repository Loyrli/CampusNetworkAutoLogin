# CampusNetworkAutoLogin

一个用于自动登录校园网（ePortal 新版 JSONP 门户）的工具，支持伪装设备（电脑/手机）与不同服务类型，让你无需打开浏览器即可完成认证。

## 特性

- 自动获取本机校园网 IP 与对应网卡 MAC（基于 `psutil`，过滤虚拟网卡）
- 从网关 302 重定向中补齐网关侧看到的终端信息
- 支持伪装设备（电脑、手机等）与不同服务类型（移动、联通、电信、教师/临时）
- 按服务端强制密文规则构造请求：逐字节 XOR `0x1B` → hex，账号密码额外 Base64
- 兼容新版门户约定：`encrypt=1`、双 `lang`、随机 `v` / `program_index`、一次性令牌 `rcn`
- 解析 JSONP 响应，区分「认证成功」「本来就在线」及各类失败原因
- 只提交一次，失败不盲目重试，避免触发图形验证码

## 使用方法

### 1. 安装依赖

在使用之前，你需要安装 `requests` 和 `psutil`：

```bash
pip install requests psutil
```

### 2. 配置项

打开 `eportal_login.py` 的「配置区」，只需填好账号与密码两个占位符：

```python
ACCOUNT = os.getenv("EPORTAL_ACCOUNT", "<ACCOUNT>")      # 账号主体，不含 ,device, 前缀与 @后缀
PASSWORD = os.getenv("EPORTAL_PASSWORD", "<PASSWORD>")   # 校园网密码
```

常用可选配置：

```python
DEVICE = int(os.getenv("EPORTAL_DEVICE", "0"))            # 偶数=电脑端，奇数=移动端
CARRIER = os.getenv("EPORTAL_CARRIER", "telecom")         # 网络服务类型，见下表
MAC_OVERRIDE = os.getenv("EPORTAL_MAC", "").strip()       # 留空则自动读取本机网卡 MAC
```

`CARRIER` 取值（`CARRIERS`）：

| 值 | 含义 |
|---|---|
| `cmcc` | 中国移动 |
| `telecom` | 中国电信 |
| `unicom` | 中国联通 |
| `xyw` | 教师/临时 |
| `""` | 不带 `@后缀`（含义未确认，暂不使用） |

部署环境常量按抓包原值保留在配置区，**不是个人信息，一般不要改**：

| 变量 | 值 | 说明 |
|---|---|---|
| `HOST` | `192.168.200.2` | 门户服务器地址 |
| `PORT` | `803` | 新版门户端口 |
| `AC_IP` | `192.168.200.1` | 接入设备 IP，也用于本机选路 |
| `AC_NAME` | `NE40E-X16A` | 接入设备名称 |
| `JS_VERSION` | `4.5.2` | 门户前端脚本版本 |
| `XOR_KEY` | `0x1B` | 本部署的混淆密钥 |

换学校或换门户版本时，需要重新抓包确认端口、`XOR_KEY`、`AC_IP` / `AC_NAME` 与 `JS_VERSION`。旧版明文接口 `:801/eportal/?c=Portal&a=login` 在本部署已返回 HTML 错误页，不能使用。

以上配置项均可用同名环境变量覆盖，便于不改动文件即可运行：

```
EPORTAL_ACCOUNT / EPORTAL_PASSWORD / EPORTAL_DEVICE / EPORTAL_CARRIER
EPORTAL_MAC / EPORTAL_HOST / EPORTAL_PORT
```

### 3. 运行脚本

```bash
python eportal_login.py
```

脚本会自动发送一次登录请求，先输出本机 IP / MAC 与 `rcn` 状态，再原样打印服务端 JSONP 响应，最后给出「结论：」一行，例如：

- `认证成功（本次提交完成 Portal 协议认证）`
- `本来就在线（终端 IP 已在线，无需重复认证）`
- `编码层被拒`、`rcn / 会话已过期`、`已触发图形验证码`、`凭据或服务类型后缀不对`、`认证被拒`

加 `--show-url` 可打印完整请求 URL 用于排查：

```bash
python eportal_login.py --show-url
```

该 URL 仍可还原出凭据，**勿外发**。连续失败会触发门户图形验证码，因此脚本不做自动重试，遇到过期或验证码提示请隔一段时间再手动登录。

## 背景：校园网 Portal 认证是什么

### 一代与二代

校园网常见的准入控制有三类：802.1X（需客户端或系统配置）、PPPoE（拨号）、以及 **Portal 认证 / 二代 Web 认证**——后者不需要装客户端，浏览器打开任意网页时被网关重定向到认证页，提交账号密码后放行。本项目对接的是 **Dr.COM 风格、锐捷 ePortal 同类接口**，即国内高校广泛使用的二代 Web 认证形态。

### 认证链路

```
终端（未认证）
   ↓ 访问任意 HTTP 站点，被网关 302 重定向
BRAS / AC（接入设备）
   ↓ 携带终端 IP / MAC、AC IP / 名称、VLAN 等上下线信息
Portal 服务器（门户页与登录接口）
   ↓ 校验账号与密码
RADIUS / 计费系统 → 下发 ACL，放行上网
```

Portal 服务器并不直接控制网络，它靠接入设备带来的参数识别"谁、从哪台设备、哪个 VLAN 上线"，再把认证结果交给 Radius 落地。

### 参数在说什么

| 参数族 | 作用 |
|---|---|
| `wlan_user_ip` / `wlan_user_mac` | 网关眼中的终端地址与物理地址 |
| `wlan_ac_ip` / `wlan_ac_name` | 接入设备标识（`nas-ip` / `nas-id` 同类字段） |
| `wlan_vlan_id` | 用户所在 VLAN |
| `user_account` / `user_password` | 凭据；账号常带 `,设备位,账号@服务类型` 形式的前后缀，属服务端 `account_prefix` 约定，不是账号本身 |
| `login_method` / `terminal_type` / `business_type` | 认证方式、终端类型、业务类型等开关 |

### 两代接口形态

| | 旧版 | 新版 |
|---|---|---|
| 路径 | `?c=Portal&a=login`（MVC 控制器式） | `/eportal/portal/login`（REST 式） |
| 参数 | 明文，仅标准百分号编码 | 强制密文 + 终端指纹 + 会话字段 |
| 响应 | JSONP | JSONP |
| 代际标记 | `jsVersion` 较低（如 3.x） | `jsVersion` 较高（4.x） |

**端口不是协议固定值**：它由服务端配置决定，再通过接入设备重定向的 `Location` 告诉浏览器；同一台服务器上可以同时存在旧版与新版通道，端口与路径是正交的两件事。换学校或换门户版本，一切以现场 302 重定向和前端脚本为准。

### JSONP 与回调名

门户页与登录接口常不同源，普通 AJAX 会被同源策略挡住。JSONP 的做法是动态插 `<script>` 加载接口，请求时用 `callback=` 把函数名交给服务端，服务端拼接 `函数名(JSON)` 返回，浏览器一执行就调用了页面上预定义好的函数：

```
请求：...?callback=<回调名>&user_account=...&user_password=...
响应：<回调名>({"result":1,"msg":"..."});
```

回调名只是外面那层壳，常见以 `dr` 开头的编号由前端脚本按请求分配、不是协议常量；**判定成功与否只认 JSON 里的 `result` / `ret_code` / `msg`**。这也是脚本用 `parse_jsonp()` 剥壳、用 `judge()` 判定的原因。

### 密文混淆层

`encrypt=1` 会让服务端对参与混淆的字段统一执行解密方法：

```
hex 解码 → 逐字节 XOR（密钥由部署决定，见配置区 XOR_KEY）
        → is_base64encode=1 时，账号密码再解一层 Base64
```

明文参数喂给这套方法会直接把方法打异常，返回「解密请求参数方法出现异常」；而 `encrypt` / `v` / 末尾 `lang` 属于明文控制尾巴，不参与混淆，中间的 `lang=zh-cn` 参与混淆，两个同名 `lang` 必须同时保留（用 `dict` 拼 query 会吞掉前一个）。

**这是可逆混淆，不是加密**：没有密钥协商、没有完整性校验、参数可篡改可重放，且 GET 查询串会留在浏览器历史、代理/网关日志、服务器 access log 与 Referer 里。它防的是肉眼扫地址栏，防不了任何形式的分析——所以 `--show-url` 打印的地址不要外发。

### 会话与防重放

新版门户通常先由 `page/loadConfig`（少数不加密的接口之一）下发一次性令牌 `rcn`，再提交登录；`program_index` / `page_index` 带随机前缀与秒级时间戳，`v` 是四位防缓存随机数。令牌过期或缺失会回「当前页面已超时」，连续失败则可能触发图形验证码——脚本因此只提交一次、不做自动重试。

## 免责声明

本项目仅供学习和研究使用，不得用于非法用途。

## 许可证

本项目使用 [MIT 许可证](LICENSE)。

MIT 许可证允许任何人复制、修改、合并、出版、分发、再许可和/或销售软件的副本，只要他们附上原始的版权声明和许可证声明。

详细信息请参阅 [LICENSE 文件](LICENSE)。
