#!/usr/bin/env python3

import base64
import json
import os
import random
import re
import socket
import sys
import time
from urllib.parse import parse_qsl, urlencode, urlparse

try:
    import psutil
    import requests
except ImportError as e:
    sys.exit(f"缺少依赖：{e.name}，请先执行 pip install requests psutil")


# ---------------------------------------------------------------- 配置区
HOST = os.getenv("EPORTAL_HOST", "192.168.200.2")
PORT = int(os.getenv("EPORTAL_PORT", "803"))
LOGIN_PATH = "/eportal/portal/login"
LOAD_CONFIG_PATH = "/eportal/portal/page/loadConfig"
AC_IP = "192.168.200.1"
AC_NAME = "NE40E-X16A"
JS_VERSION = "4.5.2"
BASE64_LAYER = True             # is_base64encode=1：账号密码先 Base64 再 XOR+hex
USE_LOAD_CONFIG = True          # 先试 loadConfig 取一次性 rcn；失败则按模板留空
RCN_ENCRYPTED = True            # rcn 是否也走混淆层；若回解密异常可改 False
USE_REDIRECT_CONTEXT = True     # 从 302 Location 里补 userip/usermac/nasip

# 账号后缀（服务类型）
CARRIERS = {
    "cmcc":    "中国移动",
    "telecom": "中国电信",
    "unicom":  "中国联通",
    "xyw":     "教师/临时",
    "":        "不带 @后缀（含义未确认，暂不使用）",
}

ACCOUNT = os.getenv("EPORTAL_ACCOUNT", "<ACCOUNT>")           # 账号主体，不含 ,device, 前缀与 @后缀
PASSWORD = os.getenv("EPORTAL_PASSWORD", "<PASSWORD>")        # 校园网密码
DEVICE = int(os.getenv("EPORTAL_DEVICE", "0"))               # 偶数=电脑端，奇数=移动端
CARRIER = os.getenv("EPORTAL_CARRIER", "telecom")            # 取值见 CARRIERS
MAC_OVERRIDE = os.getenv("EPORTAL_MAC", "").strip()

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")
PROBE_URL = "http://www.baidu.com/"


# ---------------------------------------------------------------- 编码层
def derive_xor_key(ip: str) -> int:
    """密钥 = XOR(wlan_user_ip 每个字符的 ASCII 码)；IP 变则密钥变。"""
    key = 0
    for c in ip:
        key ^= ord(c)
    return key


def xor_hex(text: str, key: int) -> str:
    """明文 -> 逐字节 XOR -> 小写 hex（服务端解密方法的逆运算）。"""
    return bytes(ord(c) ^ key for c in text).hex()


def enc(text: str, key: int, base64_layer: bool = False) -> str:
    """按字段编码：可选先 Base64，再统一 XOR+hex。"""
    if base64_layer:
        text = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return xor_hex(text, key)


def rand_prefix(n: int = 6) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(random.choice(alphabet) for _ in range(n))


def program_index() -> str:
    return rand_prefix() + str(int(time.time()))


# ---------------------------------------------------------------- 本机信息
SKIP_NIC = ("lo", "docker", "veth", "br-", "virbr", "vmnet", "vbox",
            "virtual", "wsl", "hamachi", "tap", "tun", "teredo", "isatap")


def get_local_ip() -> str:
    """拿到「去往接入设备时内核实际选用的源地址」，并回退到遍历 10. 段网卡。

    UDP connect 不产生实际流量，只让内核做一次选路，比盲取第一个 10.* 可靠：
    多网卡（WiFi + 有线 + 虚拟网卡）时不会选错。
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((AC_IP, PORT))
        cand = s.getsockname()[0]
        if cand.startswith("10.") and not cand.startswith("127."):
            return cand
    except OSError:
        pass
    finally:
        s.close()

    for nic, addrs in psutil.net_if_addrs().items():
        if any(k in nic.lower() for k in SKIP_NIC):
            continue
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address.startswith("10."):
                return addr.address
    raise RuntimeError("没找到 10.* 校园网地址：请先连上校园网，或检查网卡是否被过滤规则排除")


def get_mac(ip: str) -> str:
    """取该 IP 所在网卡的 MAC，转成 12 位大写十六进制、无分隔符。"""
    if MAC_OVERRIDE:
        return re.sub(r"[^0-9a-fA-F]", "", MAC_OVERRIDE).upper()
    link_families = {f for f in (getattr(psutil, "AF_LINK", None),
                                 getattr(socket, "AF_PACKET", None)) if f is not None}
    for nic, addrs in psutil.net_if_addrs().items():
        if any(k in nic.lower() for k in SKIP_NIC):
            continue
        if not any(a.family == socket.AF_INET and a.address == ip for a in addrs):
            continue
        for a in addrs:
            if a.family in link_families and a.address:
                mac = re.sub(r"[^0-9a-fA-F]", "", a.address).upper()
                if len(mac) == 12:
                    return mac
    raise RuntimeError(f"找不到 {ip} 对应网卡的 MAC，可用环境变量 EPORTAL_MAC 指定")


def redirect_context() -> dict:
    """未认证时访问外网会被 302 到门户页，Location 里常带 userip/usermac/nasip。"""
    if not USE_REDIRECT_CONTEXT:
        return {}
    try:
        r = requests.get(PROBE_URL, allow_redirects=False, timeout=3,
                         headers={"User-Agent": UA})
        loc = r.headers.get("Location", "")
        if not loc:
            return {}
        return {k: v for k, v in parse_qsl(urlparse(loc).query, keep_blank_values=True)}
    except requests.RequestException:
        return {}


def fetch_rcn(session: requests.Session) -> str:
    """新版门户的一次性令牌；page/loadConfig 是唯一不加密的接口。"""
    url = f"http://{HOST}:{PORT}{LOAD_CONFIG_PATH}?program_index={program_index()}"
    try:
        r = session.get(url, timeout=3, headers={"User-Agent": UA})
        data = parse_jsonp(r.text)
        return str(data.get("data", {}).get("rcn", "") or data.get("rcn", "") or "")
    except (requests.RequestException, ValueError):
        return ""


# ---------------------------------------------------------------- 构造与解析
def build_login_url(ip: str, mac: str, rcn: str = "") -> str:
    # 服务端按它收到的 wlan_user_ip 算密钥，所以必须用最终提交的 ip 现算
    key = derive_xor_key(ip)
    if CARRIER not in CARRIERS:
        raise ValueError(f"未知服务类型 {CARRIER!r}，可用：{[k for k in CARRIERS if k]}")
    # 空 CARRIER 只是「不加 @后缀」的实现分支，不代表确认存在第五种服务类型
    account = f",{DEVICE},{ACCOUNT}" + (f"@{CARRIER}" if CARRIER else "")
    terminal_type = "1" if DEVICE % 2 == 0 else "2"

    # 有序 pair 列表：重复的 lang 必须保留；空值字段也要带上
    q = [
        ("callback",         enc("dr1003", key)),
        ("login_method",     enc("1", key)),
        ("is_base64encode",  enc("1" if BASE64_LAYER else "0", key)),
        ("user_account",     enc(account, key, BASE64_LAYER)),
        ("user_password",    enc(PASSWORD, key, BASE64_LAYER)),
        ("wlan_user_ip",     enc(ip, key)),
        ("wlan_user_ipv6",   ""),
        ("wlan_user_mac",    enc(mac, key)),
        ("wlan_vlan_id",     enc("0", key)),
        ("wlan_ac_ip",       enc(AC_IP, key)),
        ("wlan_ac_name",     enc(AC_NAME, key)),
        ("authex_enable",    ""),
        ("jsVersion",        enc(JS_VERSION, key)),
        ("uuid",             ""),
        ("terminal_type",    enc(terminal_type, key)),
        ("lang",             enc("zh-cn", key)),          # 混淆层里的语言标签
        ("user_agent",       enc(UA, key)),
        ("enable_r3",        enc("0", key)),
        ("mac_type",         enc("0", key)),
        ("rcn",              enc(rcn, key) if (rcn and RCN_ENCRYPTED) else rcn),
        ("operate",          enc("portal_login", key)),
        ("business_type",    enc("1", key)),
        ("program_index",    enc(program_index(), key)),
        ("page_index",       enc(program_index(), key)),
        ("encrypt",          "1"),                   # 明文控制尾巴
        ("v",                str(random.randint(1000, 9999))),
        ("lang",             "zh"),                  # 明文收尾，与上面重复但都要保留
    ]
    return f"http://{HOST}:{PORT}{LOGIN_PATH}?" + urlencode(q)


def parse_jsonp(text: str) -> dict:
    """剥掉 dr1003(...) 这层壳，取出里面的 JSON。"""
    m = re.match(r"^\s*[\w$.]+\s*\((.*)\)\s*;?\s*$", text or "", re.S)
    if not m:
        return {"_raw": (text or "")[:300]}
    try:
        obj = json.loads(m.group(1))
        return obj if isinstance(obj, dict) else {"_raw": m.group(1)[:300]}
    except json.JSONDecodeError:
        return {"_raw": m.group(1)[:300]}


def judge(data: dict) -> tuple:
    """返回 (是否成功, 给人看的结论)。判定只认 result / ret_code / msg。"""
    result = data.get("result")
    ret_code = data.get("ret_code")
    msg = str(data.get("msg", "") or "")

    if "解密请求参数方法出现异常" in msg:
        return False, "编码层被拒：明文参数喂给了解密方法。检查密钥派生、BASE64_LAYER 与哪些字段该混淆"
    if "当前页面已超时" in msg or "刷新页面" in msg:
        return False, "rcn / 会话已过期，需重新取一次性令牌再提交"
    if "验证码" in msg or "validCode" in str(data):
        return False, "已触发图形验证码：立刻停手，隔 10~30 分钟后浏览器手工登录一次"
    if "Radius检查账号" in msg or "密码错误" in msg or "账号不存在" in msg:
        return False, "凭据或服务类型后缀不对（cmcc=移动 / telecom=电信 / unicom=联通 / xyw=教师临时）"
    if str(result) == "1":
        return True, "认证成功（本次提交完成 Portal 协议认证）"
    if str(ret_code) == "2" or "已在线" in msg:
        return True, "本来就在线（终端 IP 已在线，无需重复认证）"
    if "_raw" in data:
        return False, "返回不是 JSONP，疑似接口下线或返回 HTML 错误页：" + data["_raw"][:160]
    return False, f"认证被拒：result={result}, ret_code={ret_code}, msg={msg or '(空)'}"


# ---------------------------------------------------------------- 主流程
def main() -> int:
    ip = get_local_ip()
    mac = get_mac(ip)
    ctx = redirect_context()
    # 重定向里给的才是网关眼中的终端信息，优先用它
    ip = ctx.get("userip") or ctx.get("wlanuserip") or ip
    mac = (ctx.get("usermac") or ctx.get("wlanusermac") or mac).replace("-", "").replace(":", "").upper()

    session = requests.Session()
    session.headers.update({"User-Agent": UA})
    rcn = fetch_rcn(session) if USE_LOAD_CONFIG else ""
    url = build_login_url(ip, mac, rcn)

    print("Now internal ip is", ip, "| mac", mac, "| rcn", rcn or "(空)")
    if "--show-url" in sys.argv:
        print(url, "\n（该 URL 仍可还原凭据，勿外发）\n", sep="")
    else:
        print("URL 已构造（加 --show-url 查看完整地址）\n")

    try:
        res = session.get(url, timeout=6).text
    except requests.RequestException as e:
        print(f"请求失败：{e}")
        return 1
    print(res)

    data = parse_jsonp(res)
    ok, why = judge(data)
    print("\n结论：", why)
    if not ok and ("超时" in why or "rcn" in why) and USE_LOAD_CONFIG:
        print("提示：重新取一次 rcn 后再提交，不要连续重放旧 URL。")
    if not ok and "验证码" in why:
        print("提示：停止脚本，等待后用浏览器手工认证一次以重置状态。")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
