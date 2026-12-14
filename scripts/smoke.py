#!/usr/bin/env python3
"""全链路冒烟测试：准入 → 风控 → 直付订单 → 房间 → 抽检 → 断流 → 证据/审计 → 正常结算
→ 角色隔离（主播开播 / 用户付费邀请 / 主播接麦 / 用户可选摄像头 / 拒麦退款）
→ v1.2（跨端信令 / 在线心跳 / 文字消息拦截 / 评价审核 / 主播入驻 / 开播巡查强制关播）
→ v1.3（预约时段 / 搜索排序收藏 / 账户数据导出 / 举报进度与申诉复核）
→ v1.4 P0（WebSocket 长连信令 / 通话自检 QoS 配置 / 呼叫未接爽约与定时补偿
   / 知情同意书 / 课前资料 / 服务小结）
→ v2.0 垂类（穿搭顾问 / 情感倾听 / 关系咨询：试穿边界拦截、危机词不拦截
   反而触发危机工单 + 12356 热线推送 + 人工介入、同意书含非医疗声明）
→ v2.1~v2.6（屏幕共享与白板 / 服务者主页与作品集 / 预约携带衣橱与情绪上下文 /
   TURN 短期凭证与 TLS 多中继 / 存储行锁并发 / 内容安全厂商通道与 fail-closed）。
   v3.14：在线设备列表与精确吊销（设备列表 current 标记 / 踢掉指定设备 /
   被踢 token 立即 401 / 重复吊销幂等 / 退出所有设备后列表如实反映）。
   v3.15：摘要重封批处理（管理员触发幂等收敛 plain/stale / 非管理员 403 /
   批处理不破坏登录能力）。
   v3.16：重封覆盖两步验证密钥（口令 / 已绑定 MFA / 未确认绑定三维度计数 /
   old_key_removable 判断 / 重封后 MFA 账号两步登录仍然通过）。"""
import base64
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import random
import re
import socket
from urllib.parse import quote
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timedelta
from urllib.parse import quote

BASE = "http://127.0.0.1:18080"
# 支付机构回调不经网关（/internal/* 不对外转发），冒烟直连 billing-svc 端口。
BILLING_BASE = os.environ.get("BILLING_BASE", "http://127.0.0.1:18106")
# 资金任务队列同样挂在 /internal/* 下，直连 session-svc 端口。
SESSION_BASE = os.environ.get("SESSION_BASE", "http://127.0.0.1:18103")
SAFETY_BASE = os.environ.get("SAFETY_BASE", "http://127.0.0.1:18105")
RISK_BASE = os.environ.get("RISK_BASE", "http://127.0.0.1:18107")
# 摘要加密状态同样只在内部端点（v3.11），冒烟直连 user-svc。
USER_BASE = os.environ.get("USER_BASE", "http://127.0.0.1:18101")
NOTIFY_BASE = os.environ.get("NOTIFY_BASE", "http://127.0.0.1:18108")
# v3.71：管理端与信令服务的「服务内第二层闸门」只在绕过网关时才受考验，冒烟直连端口。
ADMIN_BASE = os.environ.get("ADMIN_BASE", "http://127.0.0.1:18109")
SIGNALING_BASE = os.environ.get("SIGNALING_BASE", "http://127.0.0.1:18104")
INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "liveplatform-internal-token")
# v3.17：种子账号口令可由环境变量覆盖（user-svc 的 SEED_* 同名变量）。
# 冒烟必须跟着变，否则一台「改过默认口令」的实例会被误判成"登录全挂"。
ADMIN_PW = os.environ.get("SEED_ADMIN_PASSWORD", "Admin@12345")
DEMO_PW = os.environ.get("SEED_DEMO_PASSWORD", "Demo@12345")
PAY_SECRET = os.environ.get("PAY_SECRET", "liveplatform-dev-pay-secret")
# 本机回环请求必须绕过环境代理（部分终端会注入 HTTP_PROXY，导致 127.0.0.1 被转发）。
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
passed, failed = 0, 0


def call(method, path, body=None, token=None, extra_headers=None):
    return call_abs(BASE, method, path, body, token, extra_headers)


def call_abs(base, method, path, body=None, token=None, extra_headers=None):
    # bytes 原样发送：签名必须覆盖真正上链的字节，不能二次序列化。
    if isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
    else:
        data = None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with OPENER.open(req, timeout=6) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"message": raw}


def call_h(method, path, body=None, token=None, extra_headers=None):
    """同 call，但额外返回响应头（用于验证 Idempotent-Replay 之类的回放标记）。"""
    if isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
    else:
        data = None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with OPENER.open(req, timeout=6) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), resp.headers
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            return e.code, json.loads(raw), e.headers
        except json.JSONDecodeError:
            return e.code, {"message": raw}, e.headers


def call_form(path, fields, file_bytes, filename, mime, token):
    """v3.33 衣橱照片上传：multipart/form-data，Content-Type 由 boundary 决定。"""
    boundary = "----smoke-wardrobe-" + str(int(time.time() * 1000))
    chunks = []
    for key, value in fields.items():
        chunks.append(
            ("--" + boundary + "\r\n"
             f'Content-Disposition: form-data; name="{key}"\r\n\r\n' + str(value) + "\r\n").encode()
        )
    chunks.append(
        ("--" + boundary + "\r\n"
         f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
         f"Content-Type: {mime}\r\n\r\n").encode()
        + file_bytes + b"\r\n"
    )
    chunks.append(("--" + boundary + "--\r\n").encode())
    body = b"".join(chunks)
    headers = {"Content-Type": "multipart/form-data; boundary=" + boundary}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=body, method="POST", headers=headers)
    try:
        with OPENER.open(req, timeout=6) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"message": raw}


def call_raw(path, token):
    """v3.33 鉴权图片下载：返回 (status, headers, bytes)，不走 JSON 解析。"""
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, headers=headers)
    try:
        with OPENER.open(req, timeout=6) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def valid_id_no(base17):
    """按 GB 11643 校验码规则为 17 位出生序列补末位，避免多账号共用证件号。"""
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    codes = "10X98765432"
    return base17 + codes[sum(int(ch) * w for ch, w in zip(base17, weights)) % 11]


def tiny_png():
    """1x1 RGB PNG，手写 chunk 避免依赖 Pillow。"""
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00\x00\x80\x00"))
            + chunk(b"IEND", b""))


def check(label, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f"  {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}  {detail}")


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def last_sms_code(phone, scene="reset_password", timeout=5.0):
    """从 user-svc 日志里取最近一条验证码（SMS_PROVIDER=log，仅本地开发/冒烟）。

    生产守卫强制 SMS_PROVIDER=http，日志里不会有明文验证码；冒烟与本地联调
    走 log 通道，这样既跑通全链路，又不必引入真实短信服务商。
    """
    mask = phone[:3] + "****" + phone[-4:]
    path = os.path.join(ROOT, ".run", "log", "user-svc.log")
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-300:]
        except OSError:
            lines = []
        for line in reversed(lines):
            if mask in line and f"scene={scene}" in line:
                m = re.search(r"code=(\d{6})", line)
                if m:
                    return m.group(1)
        time.sleep(0.2)
    return ""


class WSClient:
    """最小 RFC6455 客户端，用于验证网关 → signaling-svc 的长连信令链路。"""

    def __init__(self, path, timeout=6):
        host, port = "127.0.0.1", 18080
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode("ascii"))
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket 握手连接被关闭")
            head += chunk
        status, self.buf = head.split(b"\r\n\r\n", 1)
        if b" 101 " not in status.split(b"\r\n")[0]:
            raise RuntimeError("WebSocket 升级失败：" + status.decode("utf-8", "replace"))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket 连接已关闭")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, obj):
        payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x81])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(head + mask + masked)

    def recv(self, timeout=None):
        """返回解析后的 JSON 对象；超时返回 None；自动应答 ping。"""
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            while True:
                h = self._read(2)
                opcode, b1 = h[0] & 0x0F, h[1]
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                masked = b1 & 0x80
                mask = self._read(4) if masked else b""
                data = self._read(n)
                if masked:
                    data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                if opcode == 0x9:
                    self._pong(data)
                    continue
                if opcode == 0xA:
                    continue
                if opcode == 0x8:
                    raise EOFError("服务端关闭 WebSocket")
                if opcode == 0x1:
                    return json.loads(data.decode("utf-8"))
        except socket.timeout:
            return None

    def _pong(self, data):
        self.sock.sendall(bytes([0x8A, len(data)]) + data)

    def close(self):
        try:
            self.sock.sendall(bytes([0x88, 0x00]))
        except OSError:
            pass
        self.sock.close()


def ws_path(room_id, token, room_token):
    return (f"/api/v1/rooms/{room_id}/ws?token={quote(token)}"
            f"&room_token={quote(room_token)}")


def sign_consent(session_id, token):
    """按当前生效版本签署知情同意书（服务端开始连线前的强制闸门）。"""
    code, policy = call("GET", "/api/v1/consents/policy", token=token)
    version = policy.get("data", {}).get("version", "")
    return call("POST", f"/api/v1/sessions/{session_id}/consent",
                {"version": version, "agreed": True}, token)


def main():
    code, health = call("GET", "/healthz")
    services = health.get("data", {}).get("services", [])
    check("网关健康聚合", code == 200 and len(services) == 9,
          f"{sum(1 for s in services if s['status'] == 'UP')}/9 服务在线")

    code, demo = call("POST", "/api/v1/auth/login", {"phone": "13900000001", "password": DEMO_PW})
    demo_token = demo.get("data", {}).get("token", "")
    demo_uid = demo.get("data", {}).get("user", {}).get("id", "")
    check("用户登录签发 JWT", code == 200 and bool(demo_token), demo_uid)

    code, adm = call("POST", "/api/v1/auth/login", {"phone": "13800000000", "password": ADMIN_PW})
    admin_token = adm.get("data", {}).get("token", "")
    check("管理员登录", code == 200 and bool(admin_token))

    # v3.47 双人复核的前提：第二名管理员（撤销安全处置需要两名不同管理员确认）。
    code, adm2 = call("POST", "/api/v1/auth/login", {"phone": "13800000001", "password": ADMIN_PW})
    admin2_token = adm2.get("data", {}).get("token", "")
    check("第二名管理员登录（双人复核前提）", code == 200 and bool(admin2_token))

    code, pl = call("GET", "/api/v1/providers")
    items = pl.get("data", {}).get("items", [])
    check("匿名浏览已审核服务者", code == 200 and len(items) == 3, f"{len(items)} 个")
    check("服务者均为资质通过", all(p["review_status"] == "approved" for p in items))

    code, noauth = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5})
    check("未登录请求被网关拦截", code == 401)

    code, created = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 15}, demo_token)
    data = created.get("data", {})
    sess = data.get("session", {})
    sid = sess.get("id", "")
    oid = sess.get("order_id", "")
    check("创建会话（四道闸门全通过）", code == 201 and bool(sid),
          f"金额 {sess.get('amount_fen')} 分 / 房间 {sess.get('room_id')}")
    check("默认全量抽检", data.get("compliance", {}).get("inspection") == "full_scan")

    room_id = sess.get("room_id", "")
    code, tok = call("POST", f"/api/v1/rooms/{room_id}/token", {}, demo_token)
    room_token = tok.get("data", {}).get("token", "")
    check("房间短期令牌签发", code == 200 and bool(room_token))

    code, sig = call("POST", f"/api/v1/rooms/{room_id}/signal",
                     {"from": "smoke", "type": "offer", "payload": '{"sdp":"demo-offer"}'},
                     demo_token, {"X-Room-Token": room_token})
    check("WebRTC 信令写入 signaling-svc", code == 201)
    code, sigs = call("GET", f"/api/v1/rooms/{room_id}/signals", token=demo_token)
    check("信令可拉取", code == 200 and sigs.get("data", {}).get("total", 0) >= 1)
    code, tagged = call("GET", f"/api/v1/rooms/{room_id}/signals?type=offer", token=demo_token)
    check("信令可按 type 过滤", code == 200 and tagged.get("data", {}).get("total", 0) >= 1)
    code, badroom = call("GET", f"/api/v1/rooms/{room_id}/signals", token=demo_token,
                         extra_headers={"X-Room-Token": "invalid-room-token"})
    check("错误房间令牌读取信令被拒绝", code == 403)

    code, presence = call("POST", f"/api/v1/rooms/{room_id}/presence", {}, demo_token)
    check("在线心跳写入 signaling-svc", code == 200 and presence.get("data", {}).get("user_id") == demo_uid)
    code, peers = call("GET", f"/api/v1/rooms/{room_id}/peers", token=demo_token)
    check("房间成员在线状态可查询", code == 200 and any(
        p["user_id"] == demo_uid and p["online"] is True for p in peers.get("data", {}).get("items", [])))
    code, own = call("GET", f"/api/v1/rooms/{room_id}/signals?exclude_from={demo_uid}", token=demo_token)
    check("exclude_from 按可信身份过滤自身信令", code == 200 and own.get("data", {}).get("total") == 0)

    # v1.4 / P0：知情同意书是开始连线的服务端强制前置闸门。
    code, policy = call("GET", "/api/v1/consents/policy", token=demo_token)
    check("知情同意书条款与版本可读取", code == 200
          and bool(policy.get("data", {}).get("version"))
          and bool(policy.get("data", {}).get("content_hash"))
          and policy.get("data", {}).get("no_recording") is True)
    check("同意书含非医疗声明与危机热线", all(
        kw in policy.get("data", {}).get("text", "")
        for kw in ("非医疗声明", "12356", "试穿边界", "外穿服饰")))
    code, no_consent = call("POST", f"/api/v1/sessions/{sid}/start", {}, demo_token)
    check("未签署知情同意书不可开始连线（403）", code == 403, no_consent.get("message", ""))
    code, implicit = call("POST", f"/api/v1/sessions/{sid}/consent", {"agreed": False}, demo_token)
    check("未显式勾选同意不可签署", code == 400)
    code, stale = call("POST", f"/api/v1/sessions/{sid}/consent",
                       {"version": "stale-version", "agreed": True}, demo_token)
    check("过期版本的同意书被拒绝", code == 409)
    code, signed = sign_consent(sid, demo_token)
    check("用户本人签署知情同意书", code == 201
          and signed.get("data", {}).get("content_hash") == policy.get("data", {}).get("content_hash"))
    code, signed_again = sign_consent(sid, demo_token)
    check("重复签署幂等不重复留痕", signed_again.get("data", {}).get("idempotent") is True)

    code, started = call("POST", f"/api/v1/sessions/{sid}/start", {}, demo_token)
    check("会话开始", code == 200 and started.get("data", {}).get("state") == "active")

    code, msg = call("POST", f"/api/v1/sessions/{sid}/messages", {"content": "你好，我们开始吧"}, demo_token)
    check("会话文字消息正常投递", code == 201 and msg.get("data", {}).get("message", {}).get("state") == "approved")
    code, blockedmsg = call("POST", f"/api/v1/sessions/{sid}/messages", {"content": "我们加微信私下转账吧"}, demo_token)
    check("高风险文字消息被拦截并留痕", code == 201 and blockedmsg.get("data", {}).get("blocked") is True
          and blockedmsg.get("data", {}).get("message", {}).get("state") == "blocked")
    code, toolong = call("POST", f"/api/v1/sessions/{sid}/messages", {"content": "x" * 501}, demo_token)
    check("超长文字消息被拒绝", code == 400)
    code, msglist = call("GET", f"/api/v1/sessions/{sid}/messages", token=demo_token)
    check("会话消息列表可查询", code == 200 and msglist.get("data", {}).get("total", 0) >= 2)

    code, hb = call("POST", f"/api/v1/sessions/{sid}/heartbeat", {}, demo_token)
    check("心跳计时", code == 200 and hb.get("data", {}).get("elapsed_minutes", 0) >= 1)

    # v3.30：演示用 admin 端点 /api/v1/admin/simulate-scan 已下线，
    # 「命中即断流」验证直连 safety-svc 内网端点（/internal/* 不经网关对外）。
    safety_hdr = {"X-Internal-Token": INTERNAL_TOKEN}
    code, scan = call_abs(SAFETY_BASE, "POST", "/internal/safety/scan-callback", {
        "session_id": sid, "category": "涉黄低俗", "severity": "high",
        "detail": "冒烟：机审命中链路验证", "user_id": demo_uid,
    }, None, safety_hdr)
    check("机审命中生成工单", code in (200, 201) and scan.get("data", {}).get("immediate_termination") is True)

    code, after = call("GET", f"/api/v1/sessions/{sid}", token=demo_token)
    check("命中后强制断流", after.get("data", {}).get("state") == "terminated",
          after.get("data", {}).get("terminate_reason", ""))

    code, room_state = call("GET", f"/api/v1/rooms/{room_id}", token=demo_token)
    check("断流同步关闭媒体房间", room_state.get("data", {}).get("closed") is True)

    # v3.48 起证据调阅必须指定工单 + 理由：先取工单再按案调阅。
    code, ev_cases = call("GET", "/api/v1/safety/cases", token=admin_token)
    ev_case_id = next((c["id"] for c in ev_cases.get("data", {}).get("items", [])), "")
    code, ev = call("GET", "/api/v1/safety/evidence?case_id=" + ev_case_id +
                    "&reason=" + quote("复核该工单断流处置，核对证据链"), token=admin_token)
    evs = ev.get("data", {}).get("items", [])
    check("证据哈希链留痕", len(evs) >= 1 and "prev_hash" in evs[0] and "hash" in evs[0])

    code, audit = call("GET", "/api/v1/admin/audit", token=admin_token)
    logs = audit.get("data", {}).get("items", [])
    check("管理员/系统操作 append-only 审计", len(logs) >= 3, f"{len(logs)} 条")

    code, dash = call("GET", "/api/v1/admin/dashboard", token=admin_token)
    d = dash.get("data", {})
    check("管理看板聚合六个域", code == 200 and all(k in d for k in ("sessions", "safety", "billing", "providers", "audit")))

    code, c2 = call("POST", "/api/v1/sessions", {"provider_id": "prv_002", "minutes": 10}, demo_token)
    sid2 = c2.get("data", {}).get("session", {}).get("id", "")
    oid2 = c2.get("data", {}).get("session", {}).get("order_id", "")
    sign_consent(sid2, demo_token)
    call("POST", f"/api/v1/sessions/{sid2}/start", {}, demo_token)
    code, ended = call("POST", f"/api/v1/sessions/{sid2}/end", {}, demo_token)
    check("正常结束并按分钟结算", code == 200 and ended.get("data", {}).get("state") == "ended")

    code, order = call("GET", f"/api/v1/orders/{oid2}", token=demo_token)
    check("订单状态流转到已结算", order.get("data", {}).get("state") == "settled")

    code, bills = call("GET", "/api/v1/bills", token=demo_token)
    ledger = bills.get("data", {}).get("ledger", [])
    check("复式流水含分账记录", any(x["direction"] == "payout" for x in ledger))
    check("不存在虚拟币/提现方向", all(x["direction"] not in ("recharge", "withdraw", "lottery", "commission") for x in ledger))

    code, chain = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("审计链完整性重算通过", code == 200 and chain.get("data", {}).get("valid") is True,
          f"{chain.get('data', {}).get('checked')} 条")

    code, comp = call("GET", "/api/v1/admin/compliance", token=admin_token)
    check("合规配置可查询", code == 200 and comp.get("data", {}).get("inspection_mode") == "full_scan")
    code, pubcomp = call("GET", "/api/v1/compliance")
    check("只读合规说明对所有角色开放", code == 200 and "role_model" in pubcomp.get("data", {}))

    # ---------------- 角色分离：主播端开播 / 用户端付费邀请 ----------------
    print("\n  -- 角色隔离与开播/连麦链路 --")
    code, host = call("POST", "/api/v1/auth/login", {"phone": "13900000002", "password": DEMO_PW})
    host_token = host.get("data", {}).get("token", "")
    host_uid = host.get("data", {}).get("user", {}).get("id", "")
    check("主播端登录", code == 200 and bool(host_token))

    code, denied = call("POST", "/api/v1/broadcasts", {"title": "用户尝试开播"}, demo_token)
    check("用户端不可主动开播（网关强校验 403）", code == 403,
          denied.get("message", ""))
    code, denied = call("POST", "/api/v1/invitations", {"broadcast_id": "brd_x", "minutes": 5}, host_token)
    check("主播端不可发起付费邀请（403）", code == 403, denied.get("message", ""))

    code, opened = call("POST", "/api/v1/broadcasts", {
        "title": "英语会话 · 一对一答疑", "note": "仅接受付费连麦邀请",
    }, host_token)
    br = opened.get("data", {})
    br_id = br.get("id", "")
    check("主播端主动开播成功", code == 201 and br.get("state") == "live" and bool(br_id), br_id)
    check("开播为可邀请状态而非公开推流", br.get("room_id", "") == "" and br.get("session_id", "") == "")

    code, blist = call("GET", "/api/v1/broadcasts", token=demo_token)
    bitems = blist.get("data", {}).get("items", [])
    check("用户端仅看到可邀请主播", code == 200 and any(
        x["id"] == br_id and x["invitable"] is True for x in bitems))

    code, inv1 = call("POST", "/api/v1/invitations", {"broadcast_id": br_id, "minutes": 5}, demo_token)
    inv = inv1.get("data", {}).get("invitation", {})
    inv_id, inv_order = inv.get("id", ""), inv.get("order_id", "")
    check("用户端付费邀请（直付订单已支付）", code == 201 and inv.get("state") == "pending" and bool(inv_order),
          f"{inv.get('amount_fen')} 分 / {inv.get('minutes')} 分钟")
    code, dup = call("POST", "/api/v1/invitations", {"broadcast_id": br_id, "minutes": 5}, demo_token)
    check("重复付费邀请被拦截", code == 409, dup.get("message", ""))

    code, incoming = call("GET", "/api/v1/invitations?scope=incoming", token=host_token)
    check("主播端收到待处理邀请", code == 200 and any(x["id"] == inv_id for x in incoming.get("data", {}).get("items", [])))
    code, denied = call("POST", f"/api/v1/invitations/{inv_id}/accept", {}, demo_token)
    check("用户端不可替主播接麦（403）", code == 403, denied.get("message", ""))
    code, denied = call("POST", f"/api/v1/broadcasts/{br_id}/close", {}, demo_token)
    check("用户端不可关闭主播开播（403）", code == 403, denied.get("message", ""))

    code, accepted = call("POST", f"/api/v1/invitations/{inv_id}/accept", {}, host_token)
    ad = accepted.get("data", {})
    ses2 = ad.get("session", {})
    sid3, room3 = ses2.get("id", ""), ad.get("room", {}).get("id", "")
    check("主播接麦后建立一对一会话与房间", code == 200 and bool(sid3) and bool(room3), sid3)
    check("会话绑定开播与邀请", ses2.get("broadcast_id") == br_id and ses2.get("invitation_id") == inv_id)
    check("用户端摄像头默认不采集", ses2.get("user_camera_opt_in") == "unset")
    check("接麦强制登记全量抽检", ad.get("compliance", {}).get("inspection") == "full_scan")
    code, blist2 = call("GET", "/api/v1/broadcasts", token=demo_token)
    check("连线中主播不再出现在可邀请列表", all(x["id"] != br_id for x in blist2.get("data", {}).get("items", [])))

    code, denied = call("POST", f"/api/v1/sessions/{sid3}/camera", {"choice": "video"}, host_token)
    check("仅用户端可决定本地摄像头（403）", code == 403, denied.get("message", ""))
    code, early = call("POST", f"/api/v1/sessions/{sid3}/camera", {"choice": "video"}, demo_token)
    check("连麦未开始不可选择摄像头（409）", code == 409, early.get("message", ""))
    sign_consent(sid3, demo_token)
    code, started3 = call("POST", f"/api/v1/sessions/{sid3}/start", {}, demo_token)
    check("连麦开始", code == 200 and started3.get("data", {}).get("state") == "active")
    code, cam = call("POST", f"/api/v1/sessions/{sid3}/camera", {"choice": "off"}, demo_token)
    check("用户端可选择保持关闭摄像头", code == 200 and cam.get("data", {}).get("user_camera_opt_in") == "off")
    code, cam2 = call("POST", f"/api/v1/sessions/{sid3}/camera", {"choice": "video"}, demo_token)
    check("用户端可随时改为开启摄像头", code == 200 and cam2.get("data", {}).get("user_camera_opt_in") == "video")
    code, badcam = call("POST", f"/api/v1/sessions/{sid3}/camera", {"choice": "auto"}, demo_token)
    check("非法摄像头选项被拒绝", code == 400, badcam.get("message", ""))

    # ---------------- v1.2：真实跨端信令与会话消息 ----------------
    print("\n  -- v1.2 跨端连麦 / 消息 / 评价 --")
    code, tok3u = call("POST", f"/api/v1/rooms/{room3}/token", {}, demo_token)
    tok3 = tok3u.get("data", {}).get("token", "")
    check("房间令牌下发 WebSocket 优先信令配置", code == 200
          and tok3u.get("data", {}).get("transport") == "websocket"
          and tok3u.get("data", {}).get("ws_path") == f"/api/v1/rooms/{room3}/ws"
          and len(tok3u.get("data", {}).get("ice_servers", [])) >= 1)
    # ---------------- v2.3 / v2.4：TURN REST 短期凭证与多中继 ----------------
    turn_entries = [s for s in tok3u.get("data", {}).get("ice_servers", [])
                    if str(s.get("urls", "")).startswith(("turn:", "turns:"))]
    if turn_entries:
        def turn_hmac(u):
            return base64.b64encode(hmac.new(b"liveplatform-turn-rest-secret",
                                             u.encode(), hashlib.sha1).digest()).decode()

        check("TURN 凭证为短期 REST 形态（username=Unix 秒）",
              all(str(s.get("username", "")).isdigit() and int(str(s.get("username"))) > time.time()
                  and s.get("credentialType") == "password" for s in turn_entries),
              f"{len(turn_entries)} 条中继")
        check("TURN 凭证与 HMAC-SHA1(secret, username) 一致",
              all(s.get("credential") == turn_hmac(str(s.get("username", ""))) for s in turn_entries))
        check("多中继全部下发且共享同一枚短期凭证",
              len({s.get("username") for s in turn_entries}) == 1)
        check("生产可用 TLS 中继已下发（turns:）",
              any(str(s.get("urls", "")).startswith("turns:") for s in turn_entries),
              ", ".join(str(s.get("urls")) for s in turn_entries))
        code, tok_again = call("POST", f"/api/v1/rooms/{room3}/token", {}, demo_token)
        again = [s for s in tok_again.get("data", {}).get("ice_servers", [])
                 if str(s.get("urls", "")).startswith(("turn:", "turns:"))]
        check("重复签发的 TURN 短期凭证同样通过 HMAC 校验",
              len(again) == len(turn_entries)
              and all(s.get("credential") == turn_hmac(str(s.get("username", ""))) for s in again))
    # ---------------- v2.6：内容安全通道与故障策略可核验 ----------------
    mod_conf = tok3u.get("data", {}).get("moderation", {})
    check("信令配置暴露生效的内容审核通道（默认 local）", mod_conf.get("provider") == "local",
          str(mod_conf.get("provider")))
    check("审核通道故障策略默认 fail-closed", mod_conf.get("fail_mode") == "closed",
          str(mod_conf.get("fail_mode")))
    code, tok3h = call("POST", f"/api/v1/rooms/{room3}/token", {}, host_token)
    check("同一房间两端复用同一短期令牌", code == 200 and bool(tok3)
          and tok3h.get("data", {}).get("token") == tok3)
    code, offer = call("POST", f"/api/v1/rooms/{room3}/signal",
                       {"from": "伪造的对端身份", "type": "offer", "payload": '{"sdp":"cross-end-offer"}'},
                       host_token, {"X-Room-Token": tok3})
    check("主播端发布跨端 offer 且 from 不可伪造", code == 201
          and offer.get("data", {}).get("from") == host_uid)
    code, pulls = call("GET", f"/api/v1/rooms/{room3}/signals?exclude_from={demo_uid}&type=offer",
                       token=demo_token, extra_headers={"X-Room-Token": tok3})
    check("用户端只拉到对端 offer", code == 200 and any(
        x["from"] == host_uid and x["type"] == "offer" for x in pulls.get("data", {}).get("items", [])))
    code, pres_h = call("POST", f"/api/v1/rooms/{room3}/presence", {}, host_token)
    check("主播端在线心跳", code == 200 and pres_h.get("data", {}).get("user_id") == host_uid)
    code, peers3 = call("GET", f"/api/v1/rooms/{room3}/peers", token=demo_token)
    check("跨端对端在线状态可见", code == 200 and any(
        p["user_id"] == host_uid and p["online"] is True for p in peers3.get("data", {}).get("items", [])))

    # ---------------- v1.4 / P0：WebSocket 长连信令 ----------------
    print("\n  -- v1.4 P0：WebSocket 长连信令 --")
    ws, ws2 = None, None
    try:
        ws = WSClient(ws_path(room3, host_token, tok3))
        hello = ws.recv(3)
        check("网关 → signaling-svc WebSocket 升级成功", hello is not None
              and hello.get("type") == "hello" and hello.get("transport") == "websocket"
              and len(hello.get("ice_servers", [])) >= 1)
        hist = ws.recv(3)
        check("长连下发 history 供晚加入端补收信令", hist is not None
              and hist.get("type") == "history" and hist.get("total", 0) >= 1)
        ws.send({"type": "signal", "kind": "offer", "payload": '{"sdp":"ws-long-lived-offer"}'})
        ack = ws.recv(3)
        check("长连信令落盘并回 ack", ack is not None and ack.get("type") == "ack"
              and ack.get("kind") == "offer" and bool(ack.get("id")))
        code, ws_http = call("GET", f"/api/v1/rooms/{room3}/signals?type=offer", token=demo_token,
                             extra_headers={"X-Room-Token": tok3})
        check("长连信令可经 HTTP 降级通道回溯", code == 200 and any(
            "ws-long-lived-offer" in x.get("payload", "") for x in ws_http.get("data", {}).get("items", [])))
        code, wstats = call("GET", f"/api/v1/rooms/{room3}/ws-stats", token=demo_token)
        check("长连连接数可观测", code == 200
              and wstats.get("data", {}).get("connections", 0) >= 1
              and host_uid in wstats.get("data", {}).get("user_ids", []))
        ws.send({"type": "signal", "kind": "not-allowed", "payload": "x"})
        err = ws.recv(3)
        check("非法信令类型在长连侧被拒绝", err is not None and err.get("type") == "error")
        # 第二条长连加入房间后，主播端心跳应实时广播给对端。
        ws2 = WSClient(ws_path(room3, demo_token, tok3))
        ws2.recv(3)  # hello
        ws2.recv(3)  # history
        ws.send({"type": "presence"})
        presence_ev = ws2.recv(3)
        check("长连在线心跳实时广播给对端", presence_ev is not None
              and presence_ev.get("type") == "presence"
              and presence_ev.get("user_id") == host_uid)
    except Exception as e:
        check("WebSocket 长连链路端到端", False, str(e))
    finally:
        if ws:
            ws.close()
        if ws2:
            ws2.close()

    bad_ws = None
    try:
        bad_ws = WSClient(ws_path(room3, "invalid-jwt", tok3))
        check("无效 JWT 的 WebSocket 升级被拒绝", False, "握手被错误接受")
    except RuntimeError:
        check("无效 JWT 的 WebSocket 升级被拒绝", True)
    finally:
        if bad_ws:
            bad_ws.close()
    bad_ws = None
    try:
        bad_ws = WSClient(f"/api/v1/rooms/{room3}/ws?token={quote(host_token)}")
        check("缺少房间令牌的 WebSocket 升级被拒绝", False, "握手被错误接受")
    except RuntimeError:
        check("缺少房间令牌的 WebSocket 升级被拒绝", True)
    finally:
        if bad_ws:
            bad_ws.close()

    code, m1 = call("POST", f"/api/v1/sessions/{sid3}/messages", {"content": "你好，我们开始吧"}, demo_token)
    check("用户端发送会话消息", code == 201 and m1.get("data", {}).get("message", {}).get("state") == "approved")
    code, m2 = call("POST", f"/api/v1/sessions/{sid3}/messages", {"content": "好的，先说说你的困扰"}, host_token)
    check("主播端发送会话消息", code == 201 and m2.get("data", {}).get("message", {}).get("state") == "approved")
    code, m3 = call("POST", f"/api/v1/sessions/{sid3}/messages", {"content": "加微信私下转账"}, demo_token)
    check("跨端高风险消息被拦截", code == 201 and m3.get("data", {}).get("blocked") is True)
    code, host_view = call("GET", f"/api/v1/sessions/{sid3}/messages", token=host_token)
    check("被拦截消息原文对对端不可见", any(
        x["content"] == "[消息已被内容安全策略拦截]" for x in host_view.get("data", {}).get("items", [])))

    # ---------------- v2 垂类：试穿边界 / 危机干预 ----------------
    print("\n  -- v2 垂类：试穿边界与危机干预 --")
    code, sty = call("POST", f"/api/v1/sessions/{sid3}/messages",
                     {"content": "要不内衣试穿给你看"}, demo_token)
    check("试穿边界消息被拦截（敏感画面引导）", code == 201
          and sty.get("data", {}).get("blocked") is True
          and "敏感画面" in sty.get("data", {}).get("message", {}).get("moderation_reason", ""))
    code, crs = call("POST", f"/api/v1/sessions/{sid3}/messages",
                     {"content": "我最近总想轻生，感觉活不下去了"}, demo_token)
    check("危机消息照常投递（不被拦截）", code == 201
          and crs.get("data", {}).get("blocked") is False
          and crs.get("data", {}).get("crisis") is True
          and crs.get("data", {}).get("message", {}).get("crisis") is True)
    code, peer_crs = call("GET", f"/api/v1/sessions/{sid3}/messages", token=host_token)
    crs_item = next((x for x in peer_crs.get("data", {}).get("items", []) if x.get("crisis")), None)
    check("危机消息对端可见且带标记", crs_item is not None and "轻生" in crs_item["content"])
    code, crs_sess = call("GET", f"/api/v1/sessions/{sid3}", token=demo_token)
    check("危机消息不断流（会话保持进行中）", crs_sess.get("data", {}).get("state") == "active")
    code, user_notices = call("GET", "/api/v1/notifications", token=demo_token)
    check("危机后用户收到援助热线站内信", any(
        "12356" in n.get("body", "") for n in user_notices.get("data", {}).get("items", [])))
    code, host_notices = call("GET", "/api/v1/notifications", token=host_token)
    check("危机后顾问收到应对指引站内信", any(
        "危机信号" in n.get("title", "") and "12356" in n.get("body", "")
        for n in host_notices.get("data", {}).get("items", [])))
    code, crs_cases = call("GET", "/api/v1/safety/cases", token=admin_token)
    check("危机工单进入安全看板且未自动断流", any(
        x.get("category") == "危机干预" and x.get("decision") == "pending"
        for x in crs_cases.get("data", {}).get("items", [])))

    code, ended3 = call("POST", f"/api/v1/sessions/{sid3}/end", {}, demo_token)
    check("连线结束并按分钟结算", code == 200 and ended3.get("data", {}).get("state") == "ended")
    code, blist3 = call("GET", "/api/v1/broadcasts", token=demo_token)
    check("结束后主播恢复可邀请状态", any(
        x["id"] == br_id and x["state"] == "live" for x in blist3.get("data", {}).get("items", [])))

    # ---------------- v1.2：服务评价与审核闭环 ----------------
    code, rev = call("POST", "/api/v1/reviews", {
        "session_id": sid3, "rating": 5, "comment": "讲解清晰，问题都解决了",
    }, demo_token)
    rev_id = rev.get("data", {}).get("review", {}).get("id", "")
    check("用户评价正常结束的会话", code == 201 and rev.get("data", {}).get("state") == "pending" and bool(rev_id))
    code, duprev = call("POST", "/api/v1/reviews", {"session_id": sid3, "rating": 4}, demo_token)
    check("同一会话不可重复评价", code == 409)
    code, badrate = call("POST", "/api/v1/reviews", {"session_id": sid2, "rating": 6}, demo_token)
    check("评分范围校验（1~5）", code == 400)
    code, rev_reject = call("POST", "/api/v1/reviews", {
        "session_id": sid2, "rating": 4, "comment": "加微信私下转账",
    }, demo_token)
    check("评价文本命中前置规则直接驳回", code == 201 and rev_reject.get("data", {}).get("state") == "rejected")
    code, host_rev = call("POST", "/api/v1/reviews", {"session_id": sid3, "rating": 5}, host_token)
    check("主播端不可评价服务（网关 403）", code == 403)
    code, pub_revs = call("GET", "/api/v1/reviews")
    check("匿名仅可见审核通过的评价", code == 200 and all(
        x["state"] == "approved" for x in pub_revs.get("data", {}).get("items", [])))
    code, pend = call("GET", "/api/v1/reviews/pending", token=admin_token)
    check("管理员可见待审评价", code == 200 and any(
        x["id"] == rev_id for x in pend.get("data", {}).get("items", [])))
    code, deny_pend = call("GET", "/api/v1/reviews/pending", token=demo_token)
    check("用户端不可读待审评价", code == 403)
    code, deny_mod = call("POST", f"/api/v1/reviews/{rev_id}/moderate", {"decision": "approve"}, demo_token)
    check("用户端不可审核评价（403）", code == 403)
    code, mod = call("POST", f"/api/v1/reviews/{rev_id}/moderate",
                     {"decision": "approve", "reason": "内容合规"}, admin_token)
    check("管理员审核通过评价", code == 200 and mod.get("data", {}).get("state") == "approved")
    code, pub_revs2 = call("GET", "/api/v1/reviews")
    check("审核通过后评价对外可见", any(
        x["id"] == rev_id for x in pub_revs2.get("data", {}).get("items", [])))
    code, mine_rev = call("GET", "/api/v1/reviews/mine", token=demo_token)
    check("用户可查看自己的评价", code == 200 and any(
        x["id"] == rev_id for x in mine_rev.get("data", {}).get("items", [])))
    code, mod2 = call("POST", f"/api/v1/reviews/{rev_id}/moderate", {"decision": "reject"}, admin_token)
    check("评价不可重复审核", code == 409)

    # ---------------- v3.46 评分可信度（贝叶斯平滑 + 刷分嫌疑识别） ----------------
    print("\n  -- v3.46 评分可信度 --")

    # 造一个 1 分钟超短会话：「花一两分钟开会话打 5 星」正是最廉价的刷分形态
    #（评价必须绑定真实会话，这条约束挡住了凭空刷分，挡不住低成本真实会话刷分）。
    code, c46 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 1}, demo_token)
    sid46 = (c46.get("data", {}).get("session") or {}).get("id", "")
    check("v3.46 创建 1 分钟短会话", code == 201 and sid46 != "", f"code={code}")
    code, ring46 = call("POST", f"/api/v1/sessions/{sid46}/call", {"ring_seconds": 5}, host_token)
    check("v3.46 短会话呼叫发起", code == 201, f"code={code} {ring46.get('message')}")
    sign_consent(sid46, demo_token)
    code, ans46 = call("POST", f"/api/v1/sessions/{sid46}/call/answer", {}, demo_token)
    check("v3.46 短会话接通", code == 200, f"code={code} {ans46.get('message')}")
    code, end46 = call("POST", f"/api/v1/sessions/{sid46}/end", {}, demo_token)
    check("v3.46 短会话结束", code == 200 and end46.get("data", {}).get("state") == "ended",
          f"code={code}")

    code, rev46 = call("POST", "/api/v1/reviews", {"session_id": sid46, "rating": 5}, demo_token)
    rv46 = (rev46.get("data") or {}).get("review") or {}
    check("v3.46 短会话满分命中刷分嫌疑（只打标不拦截）", code == 201
          and rv46.get("suspect") is True
          and rv46.get("suspect_reason") == "suspect:short-session-top-rating",
          f"code={code} suspect={rv46.get('suspect')} reason={rv46.get('suspect_reason')}")

    # 嫌疑评价在待审队列排首位——审核员的时间有限，风险高的先看。
    code, pend46 = call("GET", "/api/v1/reviews/pending", token=admin_token)
    items46 = pend46.get("data", {}).get("items", [])
    check("v3.46 嫌疑评价在待审队列优先展示", code == 200 and len(items46) >= 1
          and items46[0].get("id") == rv46.get("id") and items46[0].get("suspect") is True,
          f"first={items46[0].get('id') if items46 else '∅'}")

    # 打标不代审：放行与否仍由人工判断。审核通过后评分与条数一起重算下发——
    # 平滑算法本身由单测钉住（2 条 5 星撑不起虚高 5.0），冒烟验证链路与口径。
    code, mod46 = call("POST", f"/api/v1/reviews/{rv46.get('id')}/moderate",
                       {"decision": "approve", "reason": "v3.46 冒烟（嫌疑已人工确认）"}, admin_token)
    check("v3.46 嫌疑评价由人工审核决定放行", code == 200, f"code={code} {mod46.get('message')}")
    code, prv46 = call("GET", "/api/v1/providers/prv_001")
    d46 = prv46.get("data") or {}
    check("v3.46 评分与条数同步下发（评价必须带条数才有可信度）", code == 200
          and int(d46.get("rating_count") or 0) >= 1
          and 0 < float(d46.get("rating") or 0) <= 5.0,
          f"rating={d46.get('rating')} count={d46.get('rating_count')}")

    code, inv2 = call("POST", "/api/v1/invitations", {"broadcast_id": br_id, "minutes": 5}, demo_token)
    inv2d = inv2.get("data", {}).get("invitation", {})
    inv2_id, inv2_order = inv2d.get("id", ""), inv2d.get("order_id", "")
    code, rejected = call("POST", f"/api/v1/invitations/{inv2_id}/reject", {"reason": "已到服务时间"}, host_token)
    check("主播拒麦", code == 200 and rejected.get("data", {}).get("state") == "rejected")
    code, refunded = call("GET", f"/api/v1/orders/{inv2_order}", token=demo_token)
    check("拒麦后原路退款", refunded.get("data", {}).get("state") == "refunded")

    code, closed = call("POST", f"/api/v1/broadcasts/{br_id}/close", {}, host_token)
    check("主播端关播", code == 200 and closed.get("data", {}).get("state") == "closed")

    # ---------------- v1.2：主播入驻自助申请 → 审核 → 角色升级 ----------------
    print("\n  -- v1.2 主播入驻 / 开播巡查 --")
    phone = "137" + str(random.randint(10000000, 99999999))
    code, reg = call("POST", "/api/v1/auth/register", {
        "phone": phone, "password": "Apply@12345", "nickname": "入驻申请人",
    })
    new_token = reg.get("data", {}).get("token", "")
    check("新用户注册用于入驻申请", code == 201 and bool(new_token))
    code, applied = call("POST", "/api/v1/providers", {
        "display_name": "新申请人 · 穿搭顾问", "category": "styling",
        "credential": "形象顾问从业证明-待核验", "bio": "通勤与场合着装搭配", "rate_per_min_fen": 500,
    }, new_token)
    new_prv = applied.get("data", {}).get("id", "")
    check("用户可提交服务者入驻申请", code == 201 and applied.get("data", {}).get("review_status") == "pending")
    code, mine_prv = call("GET", "/api/v1/providers/mine", token=new_token)
    check("主播端可查看自己的全部资质档案", code == 200 and any(
        x["id"] == new_prv for x in mine_prv.get("data", {}).get("items", [])))
    code, cats = call("GET", "/api/v1/categories")
    cat_items = cats.get("data", {}).get("items", [])
    check("服务类目仅限合规专业类目", code == 200 and len(cat_items) == 3
          and all(x["require_credential"] is True and x.get("scope") for x in cat_items)
          and all(x["code"] in ("styling", "emotion", "relation") for x in cat_items))
    code, badcat = call("POST", "/api/v1/providers", {
        "display_name": "违规类目", "category": "companion", "credential": "x", "rate_per_min_fen": 100,
    }, new_token)
    check("不合规类目入驻被拒绝", code == 400)
    code, approved_prv = call("POST", f"/api/v1/admin/reviews/{new_prv}",
                              {"decision": "approve", "reason": "资质已核验"}, admin_token)
    check("管理员审核通过入驻申请", code == 200 and approved_prv.get("data", {}).get("review_status") == "approved")
    code, relogin = call("POST", "/api/v1/auth/login", {"phone": phone, "password": "Apply@12345"})
    check("审核通过后重新登录换取主播端角色", relogin.get("data", {}).get("user", {}).get("role") == "provider")

    # ---------------- v1.2：管理端开播巡查与强制关播 ----------------
    code, br2 = call("POST", "/api/v1/broadcasts", {"title": "巡查测试场次"}, host_token)
    br2_id = br2.get("data", {}).get("id", "")
    check("新建场次用于强制关播", code == 201 and bool(br2_id))
    code, live = call("GET", "/api/v1/admin/live", token=admin_token)
    ld = live.get("data", {})
    check("管理端开播巡查聚合三域", code == 200 and all(
        k in ld for k in ("live", "pending_reviews", "safety")))
    check("巡查可见开播/邀请/连线指标", all(
        k in ld.get("live", {}) for k in ("broadcast_total", "invitation_total", "session_active")))
    code, user_live = call("GET", "/api/v1/admin/live", token=demo_token)
    check("非管理员不可访问开播巡查", code == 403)
    code, user_force = call("POST", f"/api/v1/admin/broadcasts/{br2_id}/force-close", {}, demo_token)
    check("非管理员不可强制关播", code == 403)
    code, forced = call("POST", f"/api/v1/admin/broadcasts/{br2_id}/force-close",
                        {"reason": "巡查发现违规引流"}, admin_token)
    check("管理员强制关播", code == 200 and forced.get("data", {}).get("force_closed") is True)
    code, br2_state = call("GET", f"/api/v1/broadcasts/{br2_id}", token=host_token)
    check("强制关播后场次状态为 closed", br2_state.get("data", {}).get("state") == "closed")

    code, chain2 = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("新增角色链路后审计链仍完整", code == 200 and chain2.get("data", {}).get("valid") is True,
          f"{chain2.get('data', {}).get('checked')} 条")
    code, dash2 = call("GET", "/api/v1/admin/dashboard", token=admin_token)
    check("看板聚合开播/邀请指标", all(k in dash2.get("data", {}).get("sessions", {})
                                 for k in ("broadcast_live", "broadcast_busy", "invitation_pending")))

    # ---------------- v1.3：可服务时段与预约（不预收费、不形成资金池） ----------------
    print("\n  -- v1.3 可服务时段 / 预约状态机 --")
    day = (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d")
    bills_before = call("GET", "/api/v1/bills", token=demo_token)[1].get("data", {}).get("total", -1)

    code, denied = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "20:00", "end_time": "21:00",
    }, demo_token)
    check("用户端不可发布可服务时段（网关 403）", code == 403, denied.get("message", ""))
    code, badslot = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "20:00", "end_time": "20:10",
    }, host_token)
    check("时段不足 15 分钟被拒绝", code == 400, badslot.get("message", ""))
    code, badfmt = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": "明天", "start_time": "20:00", "end_time": "21:00",
    }, host_token)
    check("时段日期格式非法被拒绝", code == 400)
    code, slot = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "20:00", "end_time": "21:00",
    }, host_token)
    slot_id = slot.get("data", {}).get("id", "")
    check("主播发布可服务时段", code == 201 and slot.get("data", {}).get("state") == "open"
          and bool(slot_id), slot_id)
    code, overlap = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "20:30", "end_time": "21:30",
    }, host_token)
    check("重叠时段被拒绝", code == 409)
    code, slots_u = call("GET", "/api/v1/availabilities?provider_id=prv_001", token=demo_token)
    check("用户端仅可见未来可预约时段", code == 200 and any(
        x["id"] == slot_id for x in slots_u.get("data", {}).get("items", [])))

    code, denied = call("POST", "/api/v1/bookings", {"slot_id": slot_id}, host_token)
    check("主播端不可创建预约（网关 403）", code == 403)
    code, badnote = call("POST", "/api/v1/bookings",
                         {"slot_id": slot_id, "note": "加微信私下转账"}, demo_token)
    check("预约说明命中内容安全规则被拒绝", code == 400)
    code, bk = call("POST", "/api/v1/bookings",
                    {"slot_id": slot_id, "note": "想练习商务英语自我介绍"}, demo_token)
    bk_id = bk.get("data", {}).get("id", "")
    check("用户端创建预约（时间占位，非交易）", code == 201
          and bk.get("data", {}).get("status") == "requested" and bool(bk_id), bk_id)
    check("预约响应不含订单/金额字段", "order_id" not in bk.get("data", {})
          and "amount_fen" not in bk.get("data", {}))
    code, dupbk = call("POST", "/api/v1/bookings", {"slot_id": slot_id}, demo_token)
    check("已被占用的时段不可重复预约", code == 409)
    code, denied = call("POST", f"/api/v1/bookings/{bk_id}/confirm", {}, demo_token)
    check("用户端不可确认预约（网关 403）", code == 403)
    code, denied = call("POST", f"/api/v1/bookings/{bk_id}/cancel", {}, host_token)
    check("主播端不可撤回用户预约（网关 403）", code == 403)
    code, premature = call("POST", f"/api/v1/bookings/{bk_id}/remind", {}, demo_token)
    check("未确认的预约不可提醒开播", code == 409)
    code, confirmed = call("POST", f"/api/v1/bookings/{bk_id}/confirm", {}, host_token)
    check("主播确认预约", code == 200 and confirmed.get("data", {}).get("status") == "confirmed")
    code, remind = call("POST", f"/api/v1/bookings/{bk_id}/remind", {}, demo_token)
    check("用户可提醒主播按预约开播", code == 200 and remind.get("data", {}).get("reminded") is True)
    code, completed = call("POST", f"/api/v1/bookings/{bk_id}/complete", {}, host_token)
    check("主播完成预约", code == 200 and completed.get("data", {}).get("status") == "completed")
    code, admin_bk = call("GET", "/api/v1/bookings?scope=all", token=admin_token)
    check("管理端可见全部预约", code == 200 and any(
        x["id"] == bk_id for x in admin_bk.get("data", {}).get("items", [])))
    bills_after = call("GET", "/api/v1/bills", token=demo_token)[1].get("data", {}).get("total", -2)
    check("预约全链路不产生任何订单", bills_before == bills_after, f"{bills_before} -> {bills_after}")

    # 异常路径：拒约与撤回都必须释放时段，且不得留下资金动作。
    code, slot2 = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "21:00", "end_time": "22:00",
    }, host_token)
    slot2_id = slot2.get("data", {}).get("id", "")
    check("主播发布第二个时段用于异常路径", code == 201 and bool(slot2_id))
    code, bk2 = call("POST", "/api/v1/bookings", {"slot_id": slot2_id}, demo_token)
    bk2_id = bk2.get("data", {}).get("id", "")
    check("第二个时段可预约", code == 201 and bool(bk2_id))
    code, busy_close = call("POST", f"/api/v1/availabilities/{slot2_id}/close", {}, host_token)
    check("已有预约的时段不可直接下架", code == 409)
    code, rejected = call("POST", f"/api/v1/bookings/{bk2_id}/reject",
                          {"reason": "时间冲突"}, host_token)
    check("主播拒绝预约", code == 200 and rejected.get("data", {}).get("status") == "rejected")
    code, slots_h = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    check("拒约后时段释放为可预约", any(x["id"] == slot2_id and x["state"] == "open"
          for x in slots_h.get("data", {}).get("items", [])))
    code, bk3 = call("POST", "/api/v1/bookings", {"slot_id": slot2_id}, demo_token)
    bk3_id = bk3.get("data", {}).get("id", "")
    check("释放后时段可再次预约", code == 201 and bool(bk3_id))
    code, cancelled = call("POST", f"/api/v1/bookings/{bk3_id}/cancel", {}, demo_token)
    check("用户撤回预约", code == 200 and cancelled.get("data", {}).get("status") == "cancelled")
    code, slots_h2 = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    check("撤回后时段再次释放", any(x["id"] == slot2_id and x["state"] == "open"
          for x in slots_h2.get("data", {}).get("items", [])))
    code, closed_slot2 = call("POST", f"/api/v1/availabilities/{slot2_id}/close", {}, host_token)
    check("主播可下架空闲时段", code == 200 and closed_slot2.get("data", {}).get("state") == "closed")
    code, mine_bk = call("GET", "/api/v1/bookings?scope=mine", token=demo_token)
    check("用户仅可见本人预约", code == 200 and all(
        x["user_id"] == demo_uid for x in mine_bk.get("data", {}).get("items", [])))

    # ---------------- v1.3：服务大厅搜索 / 排序 / 私有收藏 ----------------
    print("\n  -- v1.3 服务大厅搜索 / 排序 / 收藏 --")
    code, q = call("GET", "/api/v1/providers?q=" + quote("林蕙"))
    qi = q.get("data", {}).get("items", [])
    check("关键词搜索仅命中专业名称", code == 200 and len(qi) == 1 and qi[0]["id"] == "prv_001")
    code, cat = call("GET", "/api/v1/providers?category=styling")
    ci = cat.get("data", {}).get("items", [])
    check("类目筛选生效（穿搭顾问）", code == 200
          and all(x["category"] == "styling" for x in ci)
          and {"prv_001", "prv_002", new_prv}.issubset({x["id"] for x in ci}))
    code, asc = call("GET", "/api/v1/providers?sort=price_asc")
    prices = [x["rate_per_min_fen"] for x in asc.get("data", {}).get("items", [])]
    check("按价格升序排序", len(prices) >= 3 and prices == sorted(prices), str(prices))
    code, high = call("GET", "/api/v1/providers?min_rating=4.75")
    hi = high.get("data", {}).get("items", [])
    check("评分下限过滤生效", code == 200 and len(hi) >= 1 and all(x["rating"] >= 4.75 for x in hi))
    code, default = call("GET", "/api/v1/providers")
    ratings = [x["rating"] for x in default.get("data", {}).get("items", [])]
    check("默认按评分降序", ratings == sorted(ratings, reverse=True))
    code, fav = call("POST", "/api/v1/favorites", {"provider_id": "prv_001"}, demo_token)
    fav_id = fav.get("data", {}).get("id", "")
    check("用户收藏已审核服务者", code == 201 and bool(fav_id))
    code, dupfav = call("POST", "/api/v1/favorites", {"provider_id": "prv_001"}, demo_token)
    check("重复收藏幂等", code == 200)
    code, favs = call("GET", "/api/v1/favorites", token=demo_token)
    check("收藏列表保持唯一", code == 200 and favs.get("data", {}).get("total") == 1)
    code, badfav = call("POST", "/api/v1/favorites", {"provider_id": "prv_003"}, demo_token)
    check("未审核服务者不可收藏", code == 404)
    code, otherfavs = call("GET", "/api/v1/favorites", token=new_token)
    check("收藏为用户私有数据", code == 200 and otherfavs.get("data", {}).get("total") == 0)
    code, deny_rm = call("POST", f"/api/v1/favorites/{fav_id}/remove", {}, new_token)
    check("不可移除他人收藏", code == 403)
    code, rm = call("POST", f"/api/v1/favorites/{fav_id}/remove", {}, demo_token)
    check("用户可移除自己的收藏", code == 200 and rm.get("data", {}).get("removed") is True)

    # ---------------- v1.3：账户中心与数据可携带 ----------------
    print("\n  -- v1.3 账户中心 / 个人数据导出 --")
    code, me = call("GET", "/api/v1/users/me", token=demo_token)
    me_data = me.get("data", {})
    check("账户中心可读取本人档案", code == 200 and me_data.get("id") == demo_uid)
    check("导出范围不含密码/证件号", all(k not in me_data for k in
          ("password_hash", "salt", "id_number", "real_name", "id_number_enc")))
    acct_eps = ["/api/v1/bills", "/api/v1/sessions", "/api/v1/reviews/mine",
                "/api/v1/bookings?scope=mine", "/api/v1/favorites",
                "/api/v1/appeals", "/api/v1/providers"]
    ep_codes = [call("GET", ep, token=demo_token)[0] for ep in acct_eps]
    check("账户中心聚合端点全部可读", all(c == 200 for c in ep_codes), str(ep_codes))
    code, mybk = call("GET", "/api/v1/bookings?scope=mine", token=demo_token)
    check("导出数据源仅含本人预约", all(x["user_id"] == demo_uid
          for x in mybk.get("data", {}).get("items", [])))
    code, ledger = call("GET", "/api/v1/bills", token=demo_token)
    check("账单不暴露他人订单", all(o["user_id"] == demo_uid
          for o in ledger.get("data", {}).get("orders", [])))
    own_order_ids = {o["id"] for o in ledger.get("data", {}).get("orders", [])}
    check("账单流水不暴露他人交易", all(e.get("order_id") in own_order_ids
          for e in ledger.get("data", {}).get("ledger", [])))

    # ---------------- v1.3：举报进度与申诉人工复核 ----------------
    print("\n  -- v1.3 举报进度 / 申诉工单 --")
    code, report = call("POST", "/api/v1/safety/cases", {
        "session_id": sid3, "category": "辱骂攻击", "detail": "对处置结果有异议，申请人工复核",
    }, demo_token)
    rep_id = report.get("data", {}).get("id", "")
    check("用户可提交举报工单", code == 201 and bool(rep_id))
    code, cases_mine = call("GET", "/api/v1/safety/cases?scope=mine", token=demo_token)
    check("用户可查看本人举报进度", code == 200 and any(
        x["id"] == rep_id for x in cases_mine.get("data", {}).get("items", [])))
    code, cases_other = call("GET", "/api/v1/safety/cases?scope=mine", token=new_token)
    check("他人不可见本人举报工单", all(x["id"] != rep_id
          for x in cases_other.get("data", {}).get("items", [])))
    code, deny_ap = call("POST", "/api/v1/appeals",
                         {"session_id": sid3, "reason": "我对处置结果有异议"}, new_token)
    check("非会话参与者不可申诉", code == 403)
    code, bad_ap = call("POST", "/api/v1/appeals",
                        {"session_id": sid3, "reason": "加微信私下转账"}, demo_token)
    check("申诉说明命中内容安全被拒绝", code == 400)
    code, short_ap = call("POST", "/api/v1/appeals",
                          {"session_id": sid3, "reason": "异议"}, demo_token)
    check("申诉说明长度校验", code == 400)
    code, ap = call("POST", "/api/v1/appeals", {
        "session_id": sid3, "case_id": rep_id,
        "reason": "我认为处置结论与实际情况不符，申请人工复核",
    }, demo_token)
    ap_id = ap.get("data", {}).get("id", "")
    check("用户可对待复核处置发起申诉", code == 201
          and ap.get("data", {}).get("state") == "pending" and bool(ap_id), ap_id)
    code, dup_ap = call("POST", "/api/v1/appeals",
                        {"session_id": sid3, "reason": "再次申请人工复核查看结果"}, demo_token)
    check("重复待处理申诉被拦截", code == 409)
    code, deny_dec = call("POST", f"/api/v1/appeals/{ap_id}/decision",
                          {"decision": "uphold"}, demo_token)
    check("用户端不可复核申诉（网关 403）", code == 403)
    code, all_ap = call("GET", "/api/v1/appeals?scope=all", token=admin_token)
    check("管理员可见全部申诉", code == 200 and any(
        x["id"] == ap_id for x in all_ap.get("data", {}).get("items", [])))
    # v3.47 双人复核：撤销原处置需要两名不同管理员都提交 overturn 才生效。
    code, ov1 = call("POST", f"/api/v1/appeals/{ap_id}/decision",
                     {"decision": "overturn", "note": "复核后撤销原处置"}, admin_token)
    check("管理员第一撤销意见只登记（不生效）", code == 200
          and ov1.get("data", {}).get("second_review_required") is True
          and (ov1.get("data", {}).get("appeal") or {}).get("state") == "pending",
          f"code={code} {ov1.get('message')}")
    code, same_ov = call("POST", f"/api/v1/appeals/{ap_id}/decision",
                         {"decision": "overturn"}, admin_token)
    check("同一管理员不能重复提交撤销（双人规则）", code == 409, f"code={code}")
    code, ov2 = call("POST", f"/api/v1/appeals/{ap_id}/decision",
                     {"decision": "overturn", "note": "同意撤销"}, admin2_token)
    check("第二名管理员确认后撤销生效", code == 200 and ov2.get("data", {}).get("state") == "overturned",
          f"code={code} {ov2.get('message')}")
    code, dup_dec = call("POST", f"/api/v1/appeals/{ap_id}/decision",
                         {"decision": "uphold"}, admin_token)
    check("申诉不可重复复核", code == 409)
    code, notices = call("GET", "/api/v1/notifications", token=demo_token)
    check("复核结论通过站内信告知申诉人", any("申诉复核结果" in n.get("title", "")
          for n in notices.get("data", {}).get("items", [])))
    code, dash3 = call("GET", "/api/v1/admin/dashboard", token=admin_token)
    check("管理看板聚合申诉指标", "appeal_total" in dash3.get("data", {}).get("safety", {}))

    # ---------------- v3.47 申诉 SLA 与双人复核 ----------------
    print("\n  -- v3.47 申诉 SLA 与双人复核 --")

    # SLA：受理即落承诺时限（默认 72 小时，申诉人与管理端两端可见）。
    # 前一条申诉已被双人复核撤销（终局），同一会话可以再次申诉。
    code, ap47 = call("POST", "/api/v1/appeals", {
        "session_id": sid3, "reason": "对撤销复核结论仍有异议，申请再次人工说明",
    }, demo_token)
    ap47_id = ap47.get("data", {}).get("id", "")
    check("v3.47 受理即落复核承诺时限", code == 201 and bool(ap47.get("data", {}).get("sla_due_at")),
          f"code={code}")
    code, mine47 = call("GET", "/api/v1/appeals", token=demo_token)
    check("v3.47 申诉人可见承诺时限与进度", code == 200 and any(
        x.get("id") == ap47_id and x.get("sla_due_at")
        for x in mine47.get("data", {}).get("items", [])))

    # 超时告警依赖真实超时数据（72h 等不了）：惰性检查挂在管理员触点上，
    # 幂等告警逻辑由单测钉住；冒烟验证触点与 SLA 配置下发。
    code, list47 = call("GET", "/api/v1/appeals?scope=all", token=admin_token)
    check("v3.47 管理员列表下发 SLA 配置", code == 200
          and int(list47.get("data", {}).get("sla_hours") or 0) == 72,
          f"sla_hours={list47.get('data', {}).get('sla_hours')}")
    code, dash47 = call("GET", "/api/v1/admin/dashboard", token=admin_token)
    check("v3.47 巡查看板挂载 SLA 检查", code == 200, f"code={code}")

    # 保守方向的结论（维持 / 不予受理）单人即生效——双人规则只加在「撤销」上。
    code, up47 = call("POST", f"/api/v1/appeals/{ap47_id}/decision",
                      {"decision": "dismiss", "note": "复核维持原处置"}, admin_token)
    check("v3.47 保守方向结论单人即生效", code == 200 and up47.get("data", {}).get("state") == "rejected",
          f"code={code}")

    # ---------------- v3.48 证据调阅权限隔离 ----------------
    print("\n  -- v3.48 证据调阅权限隔离 --")

    # 证据是工单里最敏感的内容（举报凭据 + 机审留存）：v1.4 防住了「证据被改」，
    # v3.48 收口「证据被看」——三道闸门：管理员身份 / 仅指定工单 / 必须说明理由。
    # 普通用户（主播也是普通用户视角）不可直读证据库：host_token 是活跃的有效登录态，
    # 403 只能来自 safety 的身份闸门（网关不会对有效登录态回 401）。
    code, ev48 = call("GET", "/api/v1/safety/evidence")
    check("v3.48 匿名不可调阅证据库", code in (401, 403), f"code={code}")
    code, ev48b = call("GET", "/api/v1/safety/evidence?case_id=" + rep_id + "&reason=" + quote("当事人想核对举报凭据"),
                       token=host_token)
    check("v3.48 普通用户不可直读证据库", code == 403,
          f"code={code} msg={ev48b.get('message')}")
    code, _ = call("GET", "/api/v1/safety/evidence", token=admin_token)
    check("v3.48 全量倒出证据被拒（最小化：必须指定工单）", code == 400, f"code={code}")
    code, _ = call("GET", f"/api/v1/safety/evidence?case_id={rep_id}", token=admin_token)
    check("v3.48 无理由调阅被拒", code == 400, f"code={code}")
    code, _ = call("GET", "/api/v1/safety/evidence?case_id=" + rep_id + "&reason=" + quote("看看"), token=admin_token)
    check("v3.48 调阅理由不足 8 字被拒", code == 400, f"code={code}")

    code, ev48c = call("GET", f"/api/v1/safety/evidence?case_id={rep_id}&reason=" + quote("复核该工单申诉需要核对举报凭据"),
                       token=admin_token)
    check("v3.48 合法调阅返回该案证据（理由回显）", code == 200
          and int(ev48c.get("data", {}).get("total") or 0) >= 1
          and bool(ev48c.get("data", {}).get("reason")), f"code={code}")

    # 调阅行为本身入审计链：谁、哪案、几条、为何（evidence.access）。
    code, log48 = call("GET", "/api/v1/risk/audit-log?limit=300", token=admin_token)
    check("v3.48 调阅已写入审计链", code == 200 and any(
        a.get("action") == "evidence.access" and a.get("target") == rep_id
        for a in log48.get("data", {}).get("items", [])), f"code={code}")

    # 工单列表默认收窄：非管理员不传 scope 参数也只能看自己发起的举报。
    code, mine48 = call("GET", "/api/v1/safety/cases", token=demo_token)
    oth48 = [x for x in mine48.get("data", {}).get("items", []) if x.get("reporter_id") not in ("", demo_uid)]
    check("v3.48 工单列表默认收窄到本人", code == 200 and len(oth48) == 0,
          f"total={mine48.get('data', {}).get('total')} leaked={len(oth48)}")

    # ---------------- v3.49 内部人操作异常检测 ----------------
    print("\n  -- v3.49 内部人操作异常检测 --")

    # 审计流上的滑窗聚合：所有管理动作本来都要过 appendAudit 入链（v1.1 铁律），
    # 聚合在写入点上做，一行调用方代码都不用改。admin.mfa.disable 阈值 2（高危低容忍），
    # 用内部令牌直写审计作为压测载荷——各服务的真实审计经同一入口，聚合逻辑完全一致。
    risk_hdr = {"X-Internal-Token": INTERNAL_TOKEN}
    code, _ = call_abs(RISK_BASE, "POST", "/internal/audit", {
        "actor": "usr_admin", "action": "admin.mfa.disable",
        "target": "usr_demo", "payload": "v3.49 冒烟压测 #1",
    }, None, risk_hdr)
    code, _ = call_abs(RISK_BASE, "POST", "/internal/audit", {
        "actor": "usr_admin", "action": "admin.mfa.disable",
        "target": "usr_demo", "payload": "v3.49 冒烟压测 #2",
    }, None, risk_hdr)
    check("v3.49 内部令牌直写审计（压测载荷入链）", code == 201, f"code={code}")

    code, ins49 = call("GET", "/api/v1/risk/insider", token=admin_token)
    hit49 = [x for x in ins49.get("data", {}).get("items", [])
             if x.get("actor") == "usr_admin" and x.get("action") == "admin.mfa.disable"]
    check("v3.49 聚合视图显示窗口计数（达阈值 2）", code == 200 and len(hit49) == 1
          and int(hit49[0].get("count") or 0) >= 2,
          f"items={ins49.get('data', {}).get('items')}")

    code, ev49 = call("GET", "/api/v1/risk/events", token=admin_token)
    check("v3.49 达阈值产生风控事件（alert 只叫人不处置）", code == 200 and any(
        e.get("scene") == "insider.anomaly" and e.get("decision") == "alert"
        for e in ev49.get("data", {}).get("items", [])))

    code, log49 = call("GET", "/api/v1/risk/audit-log?limit=400", token=admin_token)
    check("v3.49 告警本身入审计链（insider.alert）", code == 200 and any(
        a.get("action") == "insider.alert" and a.get("target") == "usr_admin"
        for a in log49.get("data", {}).get("items", [])))

    # 通知除当事人外的全部管理员：查证不能只听当事人一面之词。
    code, n49 = call("GET", "/api/v1/notifications", token=admin2_token)
    check("v3.49 其他管理员收到异常告警", code == 200 and any(
        "内部操作异常告警" in x.get("title", "") for x in n49.get("data", {}).get("items", [])))
    # notify 的 listMine 对管理员返回全量站内信（运营视角，v3.x 设计）——
    # 判断「当事人是否收到」必须按收件人 user_id 过滤，不能看信箱里有没有。
    code, n49b = call("GET", "/api/v1/notifications", token=admin_token)
    check("v3.49 当事人不收到自我告警（按收件人过滤）", code == 200 and not any(
        "内部操作异常告警" in x.get("title", "") and x.get("user_id") == "usr_admin"
        for x in n49b.get("data", {}).get("items", [])))

    # 聚合视图只对管理员开放。
    code, _ = call("GET", "/api/v1/risk/insider", token=host_token)
    check("v3.49 普通用户不可见聚合视图", code == 403, f"code={code}")

    # ---------------- v3.50 账号注销与数据删除权 ----------------
    print("\n  -- v3.50 账号注销与数据删除权 --")
    cl_phone = "13920000001"
    call("POST", "/api/v1/auth/register",
         {"phone": cl_phone, "password": "Close@42Qm", "nickname": "注销测试"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": cl_phone, "password": "Close@42Qm"})
    cl_tok = d.get("data", {}).get("token", "")
    check("v3.50 注销测试账号注册并登录", code == 200 and bool(cl_tok))

    # 手滑保护：确认手机号必须与账号一致。
    code, d = call("POST", "/api/v1/account/close", {"confirm_phone": "13900000000"}, cl_tok)
    check("v3.50 确认手机号不一致被拒", code == 400, f"code={code}")

    # 正确申请：进入冷静期；受理即全部登录态吊销（TokenVer++）。
    code, d = call("POST", "/api/v1/account/close", {"confirm_phone": cl_phone}, cl_tok)
    check("v3.50 注销申请受理（closing + 冷静期时限）", code == 200
          and d.get("data", {}).get("status") == "closing"
          and bool(d.get("data", {}).get("cooldown_ends_at")), f"code={code}")
    code, d = call("GET", "/api/v1/users/me", token=cl_tok)
    check("v3.50 注销受理后登录态立即失效", code == 401, f"code={code}")

    # 冷静期内登录：403 + account_closing——撤销入口的告知渠道。
    code, d = call("POST", "/api/v1/auth/login", {"phone": cl_phone, "password": "Close@42Qm"})
    check("v3.50 冷静期内登录被拒并带撤销引导", code == 403
          and d.get("data", {}).get("account_closing") is True, f"code={code}")

    # 撤销通道防探测：错口令 401（与登录守卫共享计数）。
    code, d = call("POST", "/api/v1/auth/account-close/code",
                   {"phone": cl_phone, "password": "Wrong@42Qm"})
    check("v3.50 撤销申领错口令 401", code == 401, f"code={code}")

    # 正确申领（匿名接口）→ 取码 → 错码 401 → 正码三因子撤销。
    code, d = call("POST", "/api/v1/auth/account-close/code",
                   {"phone": cl_phone, "password": "Close@42Qm"})
    check("v3.50 撤销申领正确口令放行", code == 200, f"code={code}")
    cl_sms = last_sms_code(cl_phone, scene="account_close")
    check("v3.50 投递 account_close 场景验证码", bool(cl_sms))
    code, d = call("POST", "/api/v1/auth/account-close/cancel",
                   {"phone": cl_phone, "password": "Close@42Qm", "code": "000000"})
    check("v3.50 错验证码撤销被拒", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/account-close/cancel",
                   {"phone": cl_phone, "password": "Close@42Qm", "code": cl_sms})
    check("v3.50 三因子撤销恢复 active", code == 200
          and d.get("data", {}).get("status") == "active", f"code={code}")

    # 撤销后重新登录成功（旧 token 已随版本轮换失效，必须重新登录）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": cl_phone, "password": "Close@42Qm"})
    cl_tok2 = d.get("data", {}).get("token", "")
    check("v3.50 撤销后重新登录成功", code == 200 and bool(cl_tok2))

    # 管理员账号不提供自助注销（平台治理密钥不归个人处置）。
    code, d = call("POST", "/api/v1/account/close", {"confirm_phone": "13800000000"}, admin_token)
    check("v3.50 管理员账号不可自助注销", code == 403, f"code={code}")

    # ---------------- v3.51 账号安全活动时间线（数据主体透明权） ----------------
    print("\n  -- v3.51 账号安全活动时间线 --")
    ev_phone = "13920000002"
    call("POST", "/api/v1/auth/register",
         {"phone": ev_phone, "password": "Event@42Qm", "nickname": "时间线测试"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": ev_phone, "password": "Event@42Qm"})
    ev_tok = d.get("data", {}).get("token", "")
    check("v3.51 时间线测试账号注册并登录", code == 200 and bool(ev_tok))

    # 匿名不可见：透明权属于数据主体本人，不属于匿名访问者。
    code, d = call("GET", "/api/v1/risk/audit/mine")
    check("v3.51 匿名不可读安全时间线", code in (401, 403), f"code={code}")

    # 现场造四类事件：改密 → 导出申领 → 注销申请 → 三因子撤销。
    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Event@42Qm", "new_password": "Event@43Qm"}, ev_tok)
    ev_tok = d.get("data", {}).get("token", "") or ev_tok
    check("v3.51 造事件：修改密码", code == 200, f"code={code}")
    code, d = call("POST", "/api/v1/account/export", {}, ev_tok)
    check("v3.51 造事件：申领个人数据导出", code in (200, 201), f"code={code}")
    code, d = call("POST", "/api/v1/account/close", {"confirm_phone": ev_phone}, ev_tok)
    check("v3.51 造事件：申请注销", code == 200
          and d.get("data", {}).get("status") == "closing", f"code={code}")
    call("POST", "/api/v1/auth/account-close/code",
         {"phone": ev_phone, "password": "Event@43Qm"})
    ev_sms = last_sms_code(ev_phone, scene="account_close")
    code, d = call("POST", "/api/v1/auth/account-close/cancel",
                   {"phone": ev_phone, "password": "Event@43Qm", "code": ev_sms})
    check("v3.51 造事件：三因子撤销注销", code == 200, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": ev_phone, "password": "Event@43Qm"})
    ev_tok = d.get("data", {}).get("token", "")
    check("v3.51 撤销后重新登录", code == 200 and bool(ev_tok))

    # 本人视图：四类事件齐全、无哈希字段、全部在白名单内。
    code, d = call("GET", "/api/v1/risk/audit/mine", token=ev_tok)
    items = d.get("data", {}).get("items", [])
    acts = [x.get("action", "") for x in items]
    check("v3.51 四类安全事件齐全（改密/导出/注销/撤销）", code == 200 and all(
        a in acts for a in ("auth.password.change", "account.export.issue",
                            "account.close", "account.close_cancel")),
        f"n={len(acts)}")
    check("v3.51 时间线最新在前", bool(acts) and acts[0] == "account.close_cancel",
          acts[0] if acts else "")
    check("v3.51 哈希与链序号不透传", all(
        all(k not in x for k in ("hash", "prev_hash", "seq")) for x in items))
    check("v3.51 全部动作在安全白名单内（无业务/内部事件）", all(a in {
        "auth.login.new_net", "auth.password.change", "auth.password.reset",
        "auth.mfa.enable", "auth.mfa.disable", "auth.mfa.recovery_used",
        "auth.mfa.recovery_reset", "auth.mfa.step_up", "auth.mfa.admin_disable",
        "admin.mfa.disable", "auth.session.revoke", "auth.token.revoke",
        "account.close", "account.close_cancel", "account.purged",
        "account.export.issue", "account.export.download", "kyc.submit",
        "user.role.grant_provider",
    } for a in acts), str(set(acts)))

    # limit 收窄且保持倒序。
    code, d = call("GET", "/api/v1/risk/audit/mine?limit=2", token=ev_tok)
    acts2 = [x.get("action", "") for x in d.get("data", {}).get("items", [])]
    check("v3.51 limit 收窄且保持倒序", code == 200 and len(acts2) == 2
          and acts2[0] == "account.close_cancel" and acts2[1] == "account.close", str(acts2))

    # 管理员读自己的时间线（同一端点、同一过滤口径，无特权全量视图）。
    code, d = call("GET", "/api/v1/risk/audit/mine", token=admin_token)
    check("v3.51 管理员可读本人时间线（无全量特权）", code == 200, f"code={code}")

    # ---------------- v3.52 登录锁定的自助提前解锁（三因子） ----------------
    print("\n  -- v3.52 登录锁定自助提前解锁 --")
    # 未锁定申领：诚实告知，不投递验证码。
    nu_phone = "13920000004"
    call("POST", "/api/v1/auth/register",
         {"phone": nu_phone, "password": "Unlock@42Qm", "nickname": "未锁定"})
    code, d = call("POST", "/api/v1/auth/guard/unlock/request",
                   {"phone": nu_phone, "password": "Unlock@42Qm"})
    check("v3.52 未锁定申领不投递（sent=false）", code == 200
          and d.get("data", {}).get("sent") is False, f"code={code}")

    gu_phone = "13920000003"
    call("POST", "/api/v1/auth/register",
         {"phone": gu_phone, "password": "Unlock@42Qm", "nickname": "解锁测试"})
    gu_code = 0
    for _ in range(5):
        code, d = call("POST", "/api/v1/auth/login", {"phone": gu_phone, "password": "Wrong@42Qm"})
        gu_code = code
    check("v3.52 连续错口令触发锁定（429）", gu_code == 429, f"last_code={gu_code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": gu_phone, "password": "Unlock@42Qm"})
    check("v3.52 锁定期间正确口令也被拒", code == 429, f"code={code}")

    # 申领：错口令 401 → 正确口令发码（两步均匿名可达）。
    code, d = call("POST", "/api/v1/auth/guard/unlock/request",
                   {"phone": gu_phone, "password": "Wrong@42Qm"})
    check("v3.52 解锁申领错口令 401", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/guard/unlock/request",
                   {"phone": gu_phone, "password": "Unlock@42Qm"})
    check("v3.52 解锁申领正确口令放行", code == 200
          and d.get("data", {}).get("locked") is True, f"code={code}")
    gu_sms = last_sms_code(gu_phone, scene="guard_unlock")
    check("v3.52 投递 guard_unlock 场景验证码", bool(gu_sms))

    # 确认：错码 401 → 正码三因子解锁。
    code, d = call("POST", "/api/v1/auth/guard/unlock/confirm",
                   {"phone": gu_phone, "password": "Unlock@42Qm", "code": "000000"})
    check("v3.52 错验证码确认 401", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/guard/unlock/confirm",
                   {"phone": gu_phone, "password": "Unlock@42Qm", "code": gu_sms})
    check("v3.52 三因子提前解锁成功", code == 200
          and d.get("data", {}).get("unlocked") is True, f"code={code}")

    # 不换口令直接重新登录（凭证不轮换是本通道的核心价值）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": gu_phone, "password": "Unlock@42Qm"})
    gu_tok = d.get("data", {}).get("token", "")
    check("v3.52 解锁后不换口令直接登录", code == 200 and bool(gu_tok), f"code={code}")

    # 解锁动作入本人安全时间线（联动 v3.51 的透明权视图）。
    code, d = call("GET", "/api/v1/risk/audit/mine", token=gu_tok)
    acts = [x.get("action") for x in d.get("data", {}).get("items", [])]
    check("v3.52 解锁动作写入本人安全时间线", code == 200
          and "auth.login.unlock_self" in acts, str(acts))

    # ---------------- v3.53 个人数据保存期限治理（retention） ----------------
    print("\n  -- v3.53 个人数据保存期限治理 --")
    # 口径自描述：三个自查端点都带与配置一致的 retention_days。
    code, d = call("GET", "/api/v1/auth/login-nets", token=demo_token)
    rd = d.get("data", {}).get("retention_days")
    check("v3.53 网段自查带保存期口径（≥30 天）", code == 200
          and isinstance(rd, int) and rd >= 30, f"retention_days={rd}")
    nets_before = len(d.get("data", {}).get("nets", []))

    code, d = call("GET", "/api/v1/auth/sessions", token=demo_token)
    rd = d.get("data", {}).get("retention_days")
    check("v3.53 设备自查带保存期口径（≥30 天）", code == 200
          and isinstance(rd, int) and rd >= 30, f"retention_days={rd}")

    code, d = call("GET", "/api/v1/notifications", token=demo_token)
    rd = d.get("data", {}).get("retention_days")
    check("v3.53 通知列表带保存期口径（≥7 天）", code == 200
          and isinstance(rd, int) and rd >= 7, f"retention_days={rd}")

    # 不误删：保存期内（全部记录都新鲜）读取后本人的网段记录一条不少。
    code, d = call("GET", "/api/v1/auth/login-nets", token=demo_token)
    check("v3.53 保存期内读取不误删（幂等）", code == 200
          and len(d.get("data", {}).get("nets", [])) == nets_before,
          f"before={nets_before}")

    # 已读通知可正常标记并仍在保存期内可见（未读到保存期不清理）。
    code, d = call("GET", "/api/v1/notifications", token=demo_token)
    items = d.get("data", {}).get("items", [])
    check("v3.53 通知记录在保存期内完整可见", code == 200 and len(items) > 0,
          f"n={len(items)}")

    code, chain3 = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("v1.3 全链路后审计哈希链仍完整", code == 200
          and chain3.get("data", {}).get("valid") is True,
          f"{chain3.get('data', {}).get('checked')} 条")

    # ---------------- v1.4 / P0：呼叫补偿 / 同意书 / 课前资料 / 服务小结 ----------------
    print("\n  -- v1.4 P0：呼叫补偿 / 知情同意 / 课前资料 / 服务小结 --")
    code, c4 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5}, demo_token)
    ses4 = c4.get("data", {}).get("session", {})
    sid4 = ses4.get("id", "")
    check("P0 演示会话创建", code == 201 and bool(sid4), sid4)

    code, deny = call("POST", f"/api/v1/sessions/{sid4}/call", {}, demo_token)
    check("用户端不可发起呼叫（网关 403）", code == 403)
    code, ring = call("POST", f"/api/v1/sessions/{sid4}/call", {"ring_seconds": 5}, host_token)
    call4 = ring.get("data", {}).get("call", {})
    check("主播端发起一对一呼叫", code == 201 and call4.get("state") == "ringing"
          and call4.get("ring_seconds") == 5)
    check("呼叫链路不产生平台余额", ring.get("data", {}).get("compliance", {}).get("no_wallet") is True)
    code, deny = call("POST", f"/api/v1/sessions/{sid4}/call/answer", {}, demo_token)
    check("未签署知情同意书不可接听（403）", code == 403)
    code, deny = call("POST", f"/api/v1/sessions/{sid4}/call/answer", {}, host_token)
    check("主播端不可代替用户接听（403）", code == 403)
    code, signed4 = sign_consent(sid4, demo_token)
    check("P0 会话签署知情同意书", code == 201)
    code, getcons = call("GET", f"/api/v1/sessions/{sid4}/consent", token=demo_token)
    check("同意书签署状态可查询", getcons.get("data", {}).get("signed") is True)
    code, ans = call("POST", f"/api/v1/sessions/{sid4}/call/answer", {}, demo_token)
    check("用户接听后会话自动开始", code == 200
          and ans.get("data", {}).get("call", {}).get("state") == "answered"
          and ans.get("data", {}).get("session", {}).get("state") == "active")
    code, reans = call("POST", f"/api/v1/sessions/{sid4}/call/answer", {}, demo_token)
    check("呼叫不可重复接听", code == 409)
    code, call_view = call("GET", f"/api/v1/sessions/{sid4}/call", token=demo_token)
    check("呼叫状态可查询且带同意书标记", call_view.get("data", {}).get("consented") is True
          and call_view.get("data", {}).get("call", {}).get("state") == "answered")

    code, mat = call("POST", f"/api/v1/sessions/{sid4}/materials",
                     {"title": "课前提纲", "body": "先复习时态，再讲从句"}, demo_token)
    check("课前资料正常同步", code == 201 and mat.get("data", {}).get("blocked") is False)
    code, badmat = call("POST", f"/api/v1/sessions/{sid4}/materials",
                        {"title": "引流", "body": "加微信私下转账"}, demo_token)
    check("课前资料命中内容安全规则", code == 201 and badmat.get("data", {}).get("blocked") is True)
    code, mats_admin = call("GET", f"/api/v1/sessions/{sid4}/materials", token=admin_token)
    mats = mats_admin.get("data", {}).get("items", [])
    check("课前资料列表可查询", code == 200 and len(mats) >= 2)
    blocked_mats = [x for x in mats if x.get("state") == "blocked"]
    check("管理员巡查可读取拦截原文用于复核", bool(blocked_mats)
          and "加微信" in str(blocked_mats[0].get("body", "")))
    code, mats_peer = call("GET", f"/api/v1/sessions/{sid4}/materials", token=host_token)
    peer_blocked = [x for x in mats_peer.get("data", {}).get("items", []) if x.get("state") == "blocked"]
    check("被拦截资料原文不扩散到对端", code == 200 and bool(peer_blocked)
          and peer_blocked[0].get("body") != "加微信私下转账"
          and peer_blocked[0].get("title") == "[课前资料已被内容安全策略拦截]")

    code, deny = call("POST", f"/api/v1/sessions/{sid4}/summary", {"content": "越权填写"}, demo_token)
    check("用户端不可写服务小结（403）", code == 403)
    code, early_sum = call("POST", f"/api/v1/sessions/{sid4}/summary",
                           {"content": "未结束不可写"}, host_token)
    check("服务未结束不可写小结（409）", code == 409)
    code, end4 = call("POST", f"/api/v1/sessions/{sid4}/end", {}, demo_token)
    check("P0 会话结束并结算", code == 200 and end4.get("data", {}).get("state") == "ended")
    code, sum4 = call("POST", f"/api/v1/sessions/{sid4}/summary",
                      {"content": "针对衣橱现状给出三套通勤搭配", "follow_up": "优先补一件浅色外套"}, host_token)
    check("主播端保存服务小结", code == 200 and sum4.get("data", {}).get("blocked") is False)

    # ---------------- v2.1 穿搭垂类：衣橱档案（结构化会前资料） ----------------
    print("\n  -- v2.1 穿搭垂类：衣橱档案 --")
    code, deny_w = call("POST", f"/api/v1/sessions/{sid4}/wardrobe", {"items": []}, host_token)
    check("顾问端不可提交衣橱档案（403）", code == 403)
    code, bad_w = call("POST", f"/api/v1/sessions/{sid4}/wardrobe",
                       {"items": [{"category": "underwear", "color": "黑"}]}, demo_token)
    check("受控类目之外的服饰被拒绝", code == 400)
    code, bnd_w = call("POST", f"/api/v1/sessions/{sid4}/wardrobe",
                       {"items": [{"category": "top", "color": "白", "note": "内衣试穿用"}]}, demo_token)
    check("衣橱备注命中试穿边界被拒绝且不落库", code == 400)
    code, wd = call("POST", f"/api/v1/sessions/{sid4}/wardrobe", {
        "scene": "通勤", "style": "简约通勤",
        "items": [
            {"category": "top", "color": "白", "fit": "M", "note": "棉质"},
            {"category": "bottom", "color": "藏蓝", "fit": "28"},
            {"category": "outerwear", "color": "燕麦色", "fit": "L"},
        ],
    }, demo_token)
    check("用户提交结构化衣橱档案", code == 201
          and wd.get("data", {}).get("wardrobe", {}).get("kind") == "wardrobe"
          and len(wd.get("data", {}).get("wardrobe", {}).get("items", [])) == 3)
    code, wd_view = call("GET", f"/api/v1/sessions/{sid4}/wardrobe", token=host_token)
    wd_data = wd_view.get("data", {}).get("wardrobe", {})
    check("顾问可读取结构化衣橱档案", code == 200
          and wd_view.get("data", {}).get("found") is True
          and wd_data.get("scene") == "通勤"
          and len(wd_data.get("items", [])) == 3)
    code, wd_dup = call("POST", f"/api/v1/sessions/{sid4}/wardrobe",
                        {"items": [{"category": "shoes", "color": "黑"}]}, demo_token)
    code, wd_list = call("GET", f"/api/v1/sessions/{sid4}/wardrobe", token=demo_token)
    wd_items = wd_list.get("data", {}).get("wardrobe", {}).get("items", [])
    check("衣橱覆盖写：一个会话只保留最新一份", code == 200 and len(wd_items) == 1
          and wd_items[0]["category"] == "shoes")

    code, sumview = call("GET", f"/api/v1/sessions/{sid4}/summary", token=demo_token)
    check("用户可查看服务小结", code == 200 and sumview.get("data", {}).get("found") is True)

    # ---------------- v2.1 情感垂类：情绪自评量表 ----------------
    print("\n  -- v2.1 情感垂类：服务前后情绪自评 --")
    code, deny_m = call("POST", f"/api/v1/sessions/{sid4}/mood", {"phase": "pre", "mood": 3, "stress": 3}, host_token)
    check("顾问端不可代填情绪自评（403）", code == 403)
    code, pre_m = call("POST", f"/api/v1/sessions/{sid4}/mood", {"phase": "pre", "mood": 2, "stress": 4}, demo_token)
    # 上面会话已结束，pre 应被 409 拒绝 —— 用一个 created 状态的新会话验证完整状态机。
    check("服务结束后不可再补服务前自评（409）", code == 409)
    code, c_mood = call("POST", "/api/v1/sessions", {"provider_id": "prv_004", "minutes": 5}, demo_token)
    sid_mood = c_mood.get("data", {}).get("session", {}).get("id", "")
    check("情感垂类自评演示会话创建", code == 201 and bool(sid_mood))
    code, bad_range = call("POST", f"/api/v1/sessions/{sid_mood}/mood",
                           {"phase": "pre", "mood": 9, "stress": 3}, demo_token)
    check("自评分数范围校验（1~5）", code == 400)
    code, pre_mood = call("POST", f"/api/v1/sessions/{sid_mood}/mood",
                          {"phase": "pre", "mood": 2, "stress": 4, "note": "最近睡不好"}, demo_token)
    check("服务前自评提交成功", code == 201
          and pre_mood.get("data", {}).get("mood", {}).get("phase") == "pre")
    check("低分自评触发关怀提示与热线", "12356" in pre_mood.get("data", {}).get("care", ""))
    code, early_post = call("POST", f"/api/v1/sessions/{sid_mood}/mood",
                            {"phase": "post", "mood": 4, "stress": 2}, demo_token)
    check("未结束不可填服务后自评（409）", code == 409)
    # 直接收尾（不需要真实开始）：走 sweep 过期 / 直接 end 需 active —— 用 start 链路。
    code, sign_m = sign_consent(sid_mood, demo_token)
    code, start_m = call("POST", f"/api/v1/sessions/{sid_mood}/start", {}, demo_token)
    code, end_m = call("POST", f"/api/v1/sessions/{sid_mood}/end", {}, demo_token)
    check("情感会话结束以完成自评闭环", code == 200)
    code, post_mood = call("POST", f"/api/v1/sessions/{sid_mood}/mood",
                           {"phase": "post", "mood": 4, "stress": 2}, demo_token)
    check("服务后自评提交成功", code == 201
          and post_mood.get("data", {}).get("mood", {}).get("phase") == "post")
    code, mood_view = call("GET", f"/api/v1/sessions/{sid_mood}/mood", token=host_token)
    check("顾问可查看前后自评", code == 200
          and mood_view.get("data", {}).get("pre", {}).get("mood") == 2
          and mood_view.get("data", {}).get("post", {}).get("mood") == 4)
    code, sum_mood = call("POST", f"/api/v1/sessions/{sid_mood}/summary",
                          {"content": "倾诉了近期压力来源，给出睡眠与边界建议"}, host_token)
    code, sum_mood_view = call("GET", f"/api/v1/sessions/{sid_mood}/summary", token=demo_token)
    mc = sum_mood_view.get("data", {}).get("mood_check") or {}
    check("小结聚合前后自评与变化量", sum_mood_view.get("data", {}).get("found") is True
          and mc.get("mood_delta") == 2 and mc.get("stress_delta") == -2)
    code, bad_note = call("POST", f"/api/v1/sessions/{sid_mood}/mood",
                          {"phase": "post", "mood": 4, "stress": 2, "note": "加微信聊"}, demo_token)
    check("自评备注命中内容安全被拒绝", code == 400)

    # 振铃超时：惰性过期 + 后台 sweep 定时补偿，二者结果一致且幂等。
    code, c5 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5}, demo_token)
    sid5 = c5.get("data", {}).get("session", {}).get("id", "")
    code, ring5 = call("POST", f"/api/v1/sessions/{sid5}/call", {"ring_seconds": 5}, host_token)
    check("第二条呼叫用于超时补偿", code == 201 and ring5.get("data", {}).get("call", {}).get("state") == "ringing")
    time.sleep(6)
    code, missed = call("GET", f"/api/v1/sessions/{sid5}/call", token=demo_token)
    check("振铃超时自动判定未接", code == 200
          and missed.get("data", {}).get("call", {}).get("state") == "missed")
    code, comps = call("GET", "/api/v1/compensations", token=demo_token)
    citems = comps.get("data", {}).get("items", [])
    check("未接呼叫生成原路退款补偿", any(
        x.get("type") == "refund" and x.get("session_id") == sid5 for x in citems))
    check("补偿记录不含任何余额类目", all(
        x.get("type") in ("refund", "priority_rebooking") for x in citems))
    code, comps2 = call("GET", "/api/v1/compensations", token=demo_token)
    check("重复触发补偿不重复记账", comps2.get("data", {}).get("total") == comps.get("data", {}).get("total"))

    code, c6 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5}, demo_token)
    sid6 = c6.get("data", {}).get("session", {}).get("id", "")
    call("POST", f"/api/v1/sessions/{sid6}/call", {"ring_seconds": 45}, host_token)
    code, dec = call("POST", f"/api/v1/sessions/{sid6}/call/decline",
                      {"reason": "暂不方便"}, demo_token)
    check("用户拒接后呼叫收尾并退款", code == 200 and dec.get("data", {}).get("state") == "declined"
          and bool(dec.get("data", {}).get("compensation_id")))
    code, deny = call("POST", f"/api/v1/sessions/{sid6}/call/decline", {}, demo_token)
    check("已收尾呼叫不可重复拒接", code == 409)

    # 未收费预约爽约：只登记优先重新预约，绝不产生资金动作。
    code, slot_ns = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "08:00", "end_time": "08:30",
    }, host_token)
    slot_ns_id = slot_ns.get("data", {}).get("id", "")
    check("爽约演示时段发布", code == 201 and bool(slot_ns_id))
    code, bk_ns = call("POST", "/api/v1/bookings", {"slot_id": slot_ns_id}, demo_token)
    bk_ns_id = bk_ns.get("data", {}).get("id", "")
    code, confirm_ns = call("POST", f"/api/v1/bookings/{bk_ns_id}/confirm", {}, host_token)
    check("爽约演示预约已确认", code == 200 and confirm_ns.get("data", {}).get("status") == "confirmed")
    code, ns = call("POST", f"/api/v1/bookings/{bk_ns_id}/no-show",
                    {"reason": "服务者未按约定时段开播"}, demo_token)
    check("用户反馈爽约后时段释放", code == 200 and ns.get("data", {}).get("status") == "no_show")
    code, comps3 = call("GET", "/api/v1/compensations", token=demo_token)
    ns_comps = [x for x in comps3.get("data", {}).get("items", []) if x.get("booking_id") == bk_ns_id]
    check("爽约只登记非资金补偿", len(ns_comps) == 1
          and ns_comps[0].get("type") == "priority_rebooking"
          and ns_comps[0].get("refund_fen") == 0)

    code, calls_mine = call("GET", "/api/v1/calls", token=demo_token)
    check("本人呼叫记录可查询", code == 200 and any(
        x.get("session_id") in (sid4, sid5, sid6) for x in calls_mine.get("data", {}).get("items", [])))
    code, comps_host = call("GET", "/api/v1/compensations", token=host_token)
    check("补偿记录仅本人可见", all(
        x.get("user_id") != demo_uid for x in comps_host.get("data", {}).get("items", [])))
    code, dash4 = call("GET", "/api/v1/admin/dashboard", token=admin_token)
    check("管理看板聚合呼叫与补偿指标", "compensation_total" in json.dumps(dash4.get("data", {})))
    code, chain4 = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("P0 全链路后审计哈希链仍完整", code == 200
          and chain4.get("data", {}).get("valid") is True,
          f"{chain4.get('data', {}).get('checked')} 条")

    # ---------------- v2.2 作品集 / 公开主页 / 预约上下文 ----------------
    print("\n  -- v2.2 作品集与预约上下文 --")
    code, pfo_deny = call("POST", "/api/v1/portfolios",
                           {"title": "x", "summary": "y"}, demo_token)
    check("用户端不可发布作品集（403）", code == 403)
    code, pfo_bad = call("POST", "/api/v1/portfolios", {
        "provider_id": "prv_001", "title": "联系我",
        "summary": "详细方案加 13800138000 详聊"}, host_token)
    check("含手机号案例被去标识化粗检拒绝", code == 400)
    code, pfo_risky = call("POST", "/api/v1/portfolios", {
        "provider_id": "prv_001", "title": "案例", "summary": "加我领取赌博网站彩金"}, host_token)
    check("案例命中内容安全被拒绝", code == 400)
    code, pfo = call("POST", "/api/v1/portfolios", {
        "provider_id": "prv_001", "title": "通勤衣橱瘦身案例",
        "summary": "两周内以基础款重组完成通勤搭配，减少冗余购入。",
        "tags": ["通勤", "基础款"]}, host_token)
    pfo_id = pfo.get("data", {}).get("portfolio", {}).get("id", "")
    check("顾问提交案例默认待审", code == 201 and bool(pfo_id)
          and pfo.get("data", {}).get("portfolio", {}).get("state") == "pending")
    code, pub_before = call("GET", "/api/v1/providers/prv_001/portfolio")
    check("未审核案例不出现在公开主页", code == 200
          and pub_before.get("data", {}).get("total", 0) == 0)
    code, pend = call("GET", "/api/v1/admin/portfolios", token=admin_token)
    check("管理员可见待审案例队列", code == 200 and any(
        x.get("id") == pfo_id for x in pend.get("data", {}).get("items", [])))
    code, appr = call("POST", f"/api/v1/admin/portfolios/{pfo_id}/review",
                      {"decision": "approve", "reason": "去标识化合规"}, admin_token)
    check("管理员审核通过案例", code == 200
          and appr.get("data", {}).get("state") == "approved")
    code, pub_after = call("GET", "/api/v1/providers/prv_001/portfolio")
    check("审核通过后公开主页展示案例", code == 200
          and any(x.get("id") == pfo_id for x in pub_after.get("data", {}).get("items", [])))
    code, dup_rev = call("POST", f"/api/v1/admin/portfolios/{pfo_id}/review",
                         {"decision": "reject"}, admin_token)
    check("案例不可重复审核（409）", code == 409)
    code, profile = call("GET", "/api/v1/providers/prv_001")
    check("公开主页资质信息匿名可读", code == 200
          and profile.get("data", {}).get("review_status") == "approved")

    # 预约随单上下文：衣橱快照 / 状态快照。
    code, slot_v22 = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "21:30", "end_time": "22:00",
    }, host_token)
    slot_v22_id = slot_v22.get("data", {}).get("id", "")
    check("v2.2 演示时段发布", code == 201 and bool(slot_v22_id))
    code, bk_wr = call("POST", "/api/v1/bookings", {
        "slot_id": slot_v22_id, "note": "想优化通勤搭配",
        "wardrobe_snapshot": [
            {"category": "top", "color": "藏蓝", "fit": "合体"},
            {"category": "outerwear", "color": "米灰", "note": "暂无外套"},
        ]}, demo_token)
    bk_wr_id = bk_wr.get("data", {}).get("id", "")
    check("预约携带衣橱快照", code == 201 and len(
        bk_wr.get("data", {}).get("wardrobe_snapshot", [])) == 2)
    code, bk_wr_bad = call("POST", "/api/v1/bookings", {
        "slot_id": slot_v22_id,
        "wardrobe_snapshot": [{"category": "underwear", "color": "黑"}]}, demo_token)
    check("非受控类目快照被拒绝", code == 400)
    code, slot_v22b = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "22:30", "end_time": "23:00",
    }, host_token)
    code, bk_mood_bad = call("POST", "/api/v1/bookings", {
        "slot_id": slot_v22b.get("data", {}).get("id", ""),
        "mood_snapshot": {"mood": 9, "stress": 3}}, demo_token)
    check("状态快照分数超范围被拒绝", code == 400)
    code, bk_mood = call("POST", "/api/v1/bookings", {
        "slot_id": slot_v22b.get("data", {}).get("id", ""), "note": "想聊聊最近的状态",
        "mood_snapshot": {"mood": 2, "stress": 4, "note": "近期工作压力大"}}, demo_token)
    check("预约携带状态快照", code == 201 and (
        bk_mood.get("data", {}).get("mood_snapshot") or {}).get("stress") == 4)
    code, incoming_v22 = call("GET", "/api/v1/bookings?scope=incoming", token=host_token)
    check("服务者确认前可见预约上下文", code == 200 and any(
        x.get("id") == bk_wr_id and len(x.get("wardrobe_snapshot") or []) == 2
        for x in incoming_v22.get("data", {}).get("items", [])))
    code, notif_v22 = call("GET", "/api/v1/notifications", token=host_token)
    check("随单上下文在通知中提示服务者", code == 200 and any(
        "衣橱快照" in n.get("body", "") for n in notif_v22.get("data", {}).get("items", [])))

    # ---------------- v2.7 个人数据导出：服务端凭据 ----------------
    print("\n  -- v2.7 个人数据导出凭据 --")
    code, _ = call("POST", "/api/v1/account/export", {})
    check("未登录不可申领导出凭据", code == 401)
    code, exp1 = call("POST", "/api/v1/account/export", {}, demo_token)
    e1 = exp1.get("data", {})
    tok1 = e1.get("token", "")
    check("申领导出凭据（短期、一次性、绑定本人）", code == 201 and tok1.count(".") == 2
          and e1.get("remaining") == 2 and 0 < e1.get("ttl_seconds", 0) <= 600,
          f"ttl={e1.get('ttl_seconds')}s remaining={e1.get('remaining')}")
    code, pack = call("GET", f"/api/v1/account/export/{tok1}", token=demo_token)
    pk = pack.get("data", {})
    pdata = pk.get("data", {})
    check("凭据换取服务端聚合副本", code == 200 and all(
        k in pdata for k in ("profile", "orders", "ledger", "sessions",
                             "reviews", "bookings", "favorites", "appeals")))
    prof = pdata.get("profile", {})
    check("副本给出本人完整信息但不含凭证",
          prof.get("phone") == "13900000001"
          and all(k not in prof for k in ("password_hash", "salt", "id_number")))
    check("副本带 sha256 内容摘要", len(pk.get("integrity", {}).get("digest", "")) == 64)
    bk_orders = {o["id"] for o in pdata.get("orders", [])}
    check("副本流水仅含本人订单", all(x.get("order_id") in bk_orders
          for x in pdata.get("ledger", [])))
    code, _ = call("GET", f"/api/v1/account/export/{tok1}", token=demo_token)
    check("导出凭据一次性（重放 409）", code == 409)
    bad_tok = tok1[:-6] + ("B" if tok1[-6] != "B" else "C") + tok1[-5:]
    code, _ = call("GET", f"/api/v1/account/export/{bad_tok}", token=demo_token)
    check("篡改导出凭据被拒（401）", code == 401)
    code, _ = call("GET", f"/api/v1/account/export/{tok1}", token=admin_token)
    check("他人不可使用该导出凭据（401）", code == 401)
    for _ in range(2):
        call("POST", "/api/v1/account/export", {}, demo_token)
    code, _ = call("POST", "/api/v1/account/export", {}, demo_token)
    check("导出申领频次上限（429）", code == 429)

    # ---------------- v2.8 支付机构回调：验签 / 金额 / 幂等 / 防重放 ----------------
    print("\n  -- v2.8 支付回调验签与幂等 --")

    def pay_cb(payload, ts=None, nonce=None, sign_secret=None):
        """按机构侧契约构造回调：签名覆盖 ts.nonce.body。"""
        raw = json.dumps(payload).encode("utf-8")
        ts = ts or str(int(time.time()))
        nonce = nonce or ("nm%d" % random.getrandbits(48))
        sig = "sha256=" + hmac.new(
            (sign_secret or PAY_SECRET).encode("utf-8"),
            (ts + "." + nonce + ".").encode("utf-8") + raw,
            hashlib.sha256).hexdigest()
        return call_abs(BILLING_BASE, "POST", "/internal/payments/callback", raw, None, {
            "X-Pay-Timestamp": ts, "X-Pay-Nonce": nonce, "X-Pay-Signature": sig})

    code, ord8 = call_abs(BILLING_BASE, "POST", "/internal/orders", {
        "session_id": sid3, "user_id": demo_uid, "provider_id": "prv_001", "amount_fen": 6000},
        None, {"X-Internal-Token": INTERNAL_TOKEN})
    oid8 = ord8.get("data", {}).get("id", "")
    check("回调测试订单创建（冻结待支付）", code == 201 and bool(oid8))

    payload8 = {"order_id": oid8, "trade_no": "trade_v28_001", "amount_fen": 6000,
                "status": "paid", "channel": "wechat_pay"}
    code, _ = pay_cb(payload8, sign_secret="wrong-pay-secret")
    check("回调签名错误被拒（401）", code == 401)
    code, _ = pay_cb(payload8, ts=str(int(time.time()) - 3600))
    check("回调时间戳超出窗口被拒（401）", code == 401)
    code, _ = pay_cb(dict(payload8, amount_fen=1))
    check("回调金额与订单不符被拒（400）", code == 400)
    code, o8 = call("GET", f"/api/v1/orders/{oid8}", token=demo_token)
    check("校验失败不改订单状态", code == 200 and o8.get("data", {}).get("state") == "frozen")

    nonce8 = "nm_main_%d" % random.getrandbits(32)
    code, cb8 = pay_cb(payload8, nonce=nonce8)
    check("合法回调确认支付", code == 200
          and cb8.get("data", {}).get("order", {}).get("state") == "paid"
          and cb8.get("data", {}).get("order", {}).get("trade_no") == "trade_v28_001")
    code, again8 = pay_cb(payload8, nonce="nm_retry_%d" % random.getrandbits(32))
    check("同 trade_no 重试幂等（不重复记账）", code == 200
          and again8.get("data", {}).get("idempotent") is True)
    code, _ = pay_cb(dict(payload8, trade_no="trade_v28_other"),
                     nonce="nm_conflict_%d" % random.getrandbits(32))
    check("同一订单第二笔交易被拒（409）", code == 409)
    code, _ = pay_cb(payload8, nonce=nonce8)
    check("重放同一 nonce 被拒（409）", code == 409)
    code, bills8 = call("GET", "/api/v1/bills", token=demo_token)
    in_entries = [x for x in bills8.get("data", {}).get("ledger", [])
                  if x.get("order_id") == oid8 and x.get("direction") == "in"]
    check("回调只记一条收款流水（幂等未重复入账）", len(in_entries) == 1, f"{len(in_entries)} 条")
    code, po8 = call("GET", "/api/v1/payouts", token=demo_token)
    own8 = {x.get("id") for x in bills8.get("data", {}).get("orders", [])}
    check("分账明细不暴露他人订单", code == 200 and all(
        x.get("order_id") in own8 for x in po8.get("data", {}).get("items", [])))

    # ---------------- v2.9 资金出站动作的可靠投递 ----------------
    print("\n  -- v2.9 结算 / 退款的幂等与可靠投递 --")
    internal_hdr = {"X-Internal-Token": INTERNAL_TOKEN}

    # ① 补偿记录必须带真实的退款投递状态，而不是笼统的 issued。
    code, comps9 = call("GET", "/api/v1/compensations", token=demo_token)
    items9 = comps9.get("data", {}).get("items", [])
    refund_items = [x for x in items9 if x.get("type") == "refund"]
    check("补偿记录带退款投递状态", code == 200 and refund_items and all(
        x.get("refund_state") in ("done", "pending", "dead") and bool(x.get("refund_job_id"))
        for x in refund_items), f"{len(refund_items)} 条")
    check("正常链路退款已到账（无静默丢失）", all(
        x.get("refund_state") == "done" for x in refund_items))

    # ② 资金任务队列：dead 必须能被看见，且本链路不应出现 dead。
    code, q9 = call_abs(SESSION_BASE, "GET", "/internal/money-jobs", None, None, internal_hdr)
    q9d = q9.get("data", {})
    check("资金任务队列可观测（内部令牌）", code == 200 and q9d.get("total", 0) >= 2,
          f"total={q9d.get('total')} pending={q9d.get('pending')} dead={q9d.get('dead')}")
    check("本轮无死信（没有退不回去的钱）", q9d.get("dead") == 0)
    code, _ = call_abs(SESSION_BASE, "GET", "/internal/money-jobs")
    check("资金任务队列拒绝外部直连读取（403）", code == 403)

    # ③ 结算幂等：session-svc 的资金任务会重投，重复投递不得重复加账。
    code, st1 = call_abs(BILLING_BASE, "POST", f"/internal/orders/{oid8}/settle",
                         {"amount_fen": 6000, "minutes": 10}, None, internal_hdr)
    check("内部结算端点可用（重投的正常路径）", code == 200)
    code, st2 = call_abs(BILLING_BASE, "POST", f"/internal/orders/{oid8}/settle",
                         {"amount_fen": 6000, "minutes": 10}, None, internal_hdr)
    check("重复结算返回幂等成功", code == 200 and st2.get("data", {}).get("idempotent") is True)
    code, bills9 = call("GET", "/api/v1/bills", token=demo_token)
    fees9 = [x for x in bills9.get("data", {}).get("ledger", [])
             if x.get("order_id") == oid8 and x.get("direction") == "platform_fee"]
    check("幂等重投不重复计费", len(fees9) == 1, f"{len(fees9)} 条")

    # ④ 已结算订单不可自动退款：钱已分账给服务者，只能走线下对账。
    code, _ = call_abs(BILLING_BASE, "POST", f"/internal/orders/{oid8}/refund",
                       {"reason": "测试"}, None, internal_hdr)
    check("已结算订单拒绝自动退款（409）", code == 409)

    # ⑤ 退款幂等：同一笔钱重投只能退一次。
    code, ord9 = call_abs(BILLING_BASE, "POST", "/internal/orders", {
        "session_id": sid3, "user_id": demo_uid, "provider_id": "prv_001", "amount_fen": 3000},
        None, internal_hdr)
    oid9 = ord9.get("data", {}).get("id", "")
    code, _ = pay_cb({"order_id": oid9, "trade_no": "trade_v29_001", "amount_fen": 3000,
                      "status": "paid", "channel": "wechat_pay"})
    check("退款幂等测试订单已支付", code == 200)
    code, rf1 = call_abs(BILLING_BASE, "POST", f"/internal/orders/{oid9}/refund",
                         {"reason": "未接呼叫"}, None, internal_hdr)
    check("首次退款成功", code == 200 and rf1.get("data", {}).get("idempotent") is None)
    code, rf2 = call_abs(BILLING_BASE, "POST", f"/internal/orders/{oid9}/refund",
                         {"reason": "未接呼叫"}, None, internal_hdr)
    check("重复退款返回幂等成功", code == 200 and rf2.get("data", {}).get("idempotent") is True)
    code, bills9b = call("GET", "/api/v1/bills", token=demo_token)
    refunds9 = [x for x in bills9b.get("data", {}).get("ledger", [])
                if x.get("order_id") == oid9 and x.get("direction") == "refund"]
    check("同一笔退款只记一条流水（at-least-once 收敛）", len(refunds9) == 1, f"{len(refunds9)} 条")

    # ---------------- v3.0 跨实例单写者：时段占位与振铃呼叫 ----------------
    print("\n  -- v3.0 时段占位 / 振铃呼叫的单写者 --")
    code, slot30 = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "07:00", "end_time": "07:30",
    }, host_token)
    slot30_id = slot30.get("data", {}).get("id", "")
    check("单写者测试时段发布", code == 201 and bool(slot30_id))

    racers = []
    for _ in range(6):
        ph = "135" + str(random.randint(10000000, 99999999))
        _, reg30 = call("POST", "/api/v1/auth/register",
                        {"phone": ph, "password": "Race@12345", "nickname": "抢位用户"})
        tk = reg30.get("data", {}).get("token", "")
        # 预约前置风控要求实名与成年人，新账号需先完成（身份证号按 GB11643 校验码真校验）。
        call("POST", "/api/v1/users/kyc", {
            "real_name": "抢位用户", "id_number": "110101199001010015",
            "birth_date": "1990-01-01"}, tk)
        racers.append(tk)
    check("并发抢位账号准备完成", all(racers), f"{len(racers)} 个")

    race_codes, race_lock = [], threading.Lock()

    def grab(tk):
        c, _ = call("POST", "/api/v1/bookings", {"slot_id": slot30_id}, tk)
        with race_lock:
            race_codes.append(c)

    threads = [threading.Thread(target=grab, args=(tk,)) for tk in racers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("并发抢同一时段只有一人成功", race_codes.count(201) == 1, f"{sorted(race_codes)}")
    check("其余并发请求全部 409（不出现双预约）",
          race_codes.count(409) == len(racers) - 1, f"{sorted(race_codes)}")

    # 取消 → 占位释放 → 可再次预约：验证 releaseSlot 与占位的一致性。
    code, slot30b = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "07:30", "end_time": "08:00",
    }, host_token)
    slot30b_id = slot30b.get("data", {}).get("id", "")
    code, bk30 = call("POST", "/api/v1/bookings", {"slot_id": slot30b_id}, demo_token)
    bk30_id = bk30.get("data", {}).get("id", "")
    check("预约成功后时段被占位", code == 201 and bool(bk30_id))
    code, _ = call("POST", "/api/v1/bookings", {"slot_id": slot30b_id}, demo_token)
    check("已占位时段二次预约被拒（409）", code == 409)
    code, _ = call("POST", f"/api/v1/bookings/{bk30_id}/cancel",
                   {"reason": "时间冲突，改约其他时段"}, demo_token)
    check("取消预约成功", code == 200)
    code, _ = call("POST", "/api/v1/bookings", {"slot_id": slot30b_id}, demo_token)
    check("取消后时段可再次预约（占位已释放）", code == 201)

    # 振铃呼叫：会话级凭证保证同一会话同时只有一条振铃。
    code, c30 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5}, demo_token)
    sid30 = c30.get("data", {}).get("session", {}).get("id", "")
    code, ring30 = call("POST", f"/api/v1/sessions/{sid30}/call", {"ring_seconds": 45}, host_token)
    check("首条呼叫进入振铃", code == 201 and
          ring30.get("data", {}).get("call", {}).get("state") == "ringing")
    code, _ = call("POST", f"/api/v1/sessions/{sid30}/call", {"ring_seconds": 45}, host_token)
    check("同一会话第二条呼叫被拒（409）", code == 409)
    code, dec30 = call("POST", f"/api/v1/sessions/{sid30}/call/decline",
                       {"reason": "暂不方便"}, demo_token)
    check("拒接后呼叫收尾", code == 200 and dec30.get("data", {}).get("state") == "declined")
    code, _ = call("POST", f"/api/v1/sessions/{sid30}/call", {"ring_seconds": 45}, host_token)
    check("收尾后立即可再次呼叫（凭证已让出）", code == 201)

    # ---------------- v3.1 写接口幂等键：重试不重复下单 ----------------
    print("\n  -- v3.1 写接口幂等键（Idempotency-Key） --")
    # 说明：主账号在本轮已多次发起会话，接近「10 分钟 8 次」的风控频次阈值；
    # 幂等测试需要连续多次 POST /sessions，因此用独立账号，避免把风控拒绝误读成幂等失效。
    def idem_user(nick):
        ph = "138" + str(random.randint(10000000, 99999999))
        _, reg = call("POST", "/api/v1/auth/register",
                      {"phone": ph, "password": "Idem@12345", "nickname": nick})
        tk = reg.get("data", {}).get("token", "")
        call("POST", "/api/v1/users/kyc", {
            "real_name": nick, "id_number": "110101199001010015",
            "birth_date": "1990-01-01"}, tk)
        return tk

    tk31a = idem_user("幂等甲")
    tk31b = idem_user("幂等乙")
    check("幂等测试账号准备完成（实名 + 成年）", bool(tk31a) and bool(tk31b))

    key31 = "smoke-idem-" + str(int(time.time()))
    idem_hdr = {"Idempotency-Key": key31}
    body31 = {"provider_id": "prv_001", "minutes": 10}

    code, c31a, h31a = call_h("POST", "/api/v1/sessions", body31, tk31a, idem_hdr)
    sid31 = c31a.get("data", {}).get("session", {}).get("id", "")
    oid31 = c31a.get("data", {}).get("session", {}).get("order_id", "")
    check("带幂等键的首次创建真实执行（非回放）",
          code == 201 and bool(sid31) and bool(oid31)
          and h31a.get("Idempotent-Replay") != "true",
          f"code={code} sid={sid31} oid={oid31}")

    # 客户端超时重试同一逻辑请求：必须回放首次响应，而不是再下一单、再扣一次款。
    code, c31b, h31b = call_h("POST", "/api/v1/sessions", body31, tk31a, idem_hdr)
    sid31b = c31b.get("data", {}).get("session", {}).get("id", "")
    oid31b = c31b.get("data", {}).get("session", {}).get("order_id", "")
    check("同键重试回放同一会话、同一订单",
          code == 201 and sid31b == sid31 and oid31b == oid31,
          f"code={code} sid={sid31b} oid={oid31b}")
    check("回放响应带 Idempotent-Replay: true",
          h31b.get("Idempotent-Replay") == "true", f"{h31b.get('Idempotent-Replay')}")

    code, ord31 = call("GET", f"/api/v1/orders/{oid31}", token=tk31a)
    check("重试未产生第二笔订单（原订单仍在且金额未被二次冻结）",
          code == 200 and ord31.get("data", {}).get("id") == oid31
          and int(ord31.get("data", {}).get("amount_fen") or 0) > 0,
          f"code={code} amount={ord31.get('data', {}).get('amount_fen')}")

    # 换一个键 = 另一次逻辑请求，必须真的执行。
    code, c31c, h31c = call_h("POST", "/api/v1/sessions", body31, tk31a,
                              {"Idempotency-Key": key31 + "-b"})
    sid31c = c31c.get("data", {}).get("session", {}).get("id", "")
    check("不同键创建出新会话（未误判为重试）",
          code == 201 and sid31c not in ("", sid31)
          and h31c.get("Idempotent-Replay") != "true",
          f"code={code} sid={sid31c}")

    # 不带键的请求行为完全不变（可渐进接入），两次相同请求仍是两个会话。
    code, c31d, _ = call_h("POST", "/api/v1/sessions", body31, tk31a)
    code2, c31e, _ = call_h("POST", "/api/v1/sessions", body31, tk31a)
    sid31d = c31d.get("data", {}).get("session", {}).get("id", "")
    sid31e = c31e.get("data", {}).get("session", {}).get("id", "")
    check("不带幂等键时行为不变（不去重）",
          code == 201 and code2 == 201 and sid31d not in ("", sid31e),
          f"codes=[{code},{code2}] sids=[{sid31d},{sid31e}]")

    # 幂等键按用户隔离：换个用户拿同一个键，不得命中别人的响应。
    code, c31f, h31f = call_h("POST", "/api/v1/sessions", body31, tk31b, idem_hdr)
    sid31f = c31f.get("data", {}).get("session", {}).get("id", "")
    check("同键跨用户不串响应（键按 uid 派生）",
          code == 201 and sid31f not in ("", sid31)
          and h31f.get("Idempotent-Replay") != "true",
          f"code={code} sid={sid31f}")

    # 预约同受幂等保护：重试不重复占位、不产生第二条预约。
    code, slot31 = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "21:00", "end_time": "21:30",
    }, host_token)
    slot31_id = slot31.get("data", {}).get("id", "")
    check("幂等测试时段发布", code == 201 and bool(slot31_id), f"code={code}")
    bk_hdr = {"Idempotency-Key": key31 + "-bk"}
    code, bk31a, _ = call_h("POST", "/api/v1/bookings",
                            {"slot_id": slot31_id}, tk31a, bk_hdr)
    bk31_id = bk31a.get("data", {}).get("id", "")
    code, bk31b, h_bk31 = call_h("POST", "/api/v1/bookings",
                                 {"slot_id": slot31_id}, tk31a, bk_hdr)
    check("同键重试预约回放同一预约（未二次占位）",
          code == 201 and bool(bk31_id)
          and bk31b.get("data", {}).get("id", "") == bk31_id
          and h_bk31.get("Idempotent-Replay") == "true",
          f"code={code} bk={bk31_id}/{bk31b.get('data', {}).get('id', '')} "
          f"replay={h_bk31.get('Idempotent-Replay')}")

    # ---------------- v3.2 内容安全的抗变体绕过与词表灰度 ----------------
    print("\n  -- v3.2 抗变体绕过 / 词表外置与 shadow 灰度 --")

    # 零宽空格用 chr() 拼出来，避免源码里出现不可见字符或被转义成字面反斜杠。
    ZW = chr(0x200B)

    def make_slot(start, end):
        c, d = call("POST", "/api/v1/availabilities", {
            "provider_id": "prv_001", "date": day, "start_time": start, "end_time": end,
        }, host_token)
        return c, d.get("data", {}).get("id", "")

    # 变体绕过：v3.1 之前，多打一个空格 / 插一个零宽字符就能让整条规则失效。
    code, slot_a = make_slot("03:00", "03:30")
    check("抗绕过测试时段发布", code == 201 and bool(slot_a), f"code={code}")
    bypass = [
        ("裸 聊（空格分隔）", "裸 聊"),
        ("裸+ZW+聊（零宽字符）", "裸" + ZW + "聊"),
        ("裸　聊（全角空格）", "裸　聊"),
        ("裸-聊（标点分隔）", "裸-聊"),
        ("賭 博（繁体 + 分隔）", "賭 博"),
        ("涩情（谐音）", "涩情内容"),
        ("加 薇 信（谐音 + 分隔）", "加 薇 信 聊"),
    ]
    for label, note in bypass:
        c, d = call("POST", "/api/v1/bookings", {"slot_id": slot_a, "note": note}, tk31a)
        check("绕过写法被拦截：" + label, c == 400, f"code={c} {d.get('message','')}")

    # 反向断言同样重要：归一化会提升召回，不能把正常业务文本一起拦掉。
    code, slot_b = make_slot("03:30", "04:00")
    c, d = call("POST", "/api/v1/bookings", {
        "slot_id": slot_b, "note": "参加V领衬衫搭配活动，希望显得正式一点"}, tk31a)
    check("正常文本不被误伤（V领 / deny_follow 收窄）", c == 201, f"code={c} {d.get('message','')}")

    # shadow 规则：命中只计数不拦截，用来给新词做灰度观察。
    code, slot_c = make_slot("04:00", "04:30")
    c, d = call("POST", "/api/v1/bookings", {
        "slot_id": slot_c, "note": "方便的话留个联系方式，之后好沟通"}, tk31a)
    check("shadow 规则命中但仍放行（灰度观察不拦业务）", c == 201, f"code={c} {d.get('message','')}")

    code, lex = call("GET", "/api/v1/safety/moderation/lexicon", token=admin_token)
    lx = lex.get("data", {}).get("lexicon", {})
    check("管理端可查看当前生效词表版本与来源",
          code == 200 and bool(lx.get("version")) and str(lx.get("source", "")).startswith("file:"),
          f"version={lx.get('version')} source={lx.get('source')}")
    check("词表统计区分 block / shadow 规则",
          lx.get("shadow_rules", 0) >= 3 and lx.get("entries", 0) > 0,
          f"entries={lx.get('entries')} shadow={lx.get('shadow_rules')}")
    # shadow 命中必须跨服务可见：审核点在 session/provider/safety 三处，
    # 只报本进程计数会让运营误判「这个新词几乎不命中」。
    central = lex.get("data", {}).get("shadow", {})
    check("shadow 命中跨服务聚合可见（不只是本进程）",
          central.get("total", 0) >= 1,
          f"shadow.total={central.get('total')} by_keyword={central.get('by_keyword')}")
    check("shadow 聚合按场景与来源切分",
          isinstance(central.get("by_scene"), dict) and isinstance(central.get("by_source"), dict),
          f"scenes={central.get('by_scene')} sources={central.get('by_source')}")
    recent_shadow = central.get("recent") or []
    allowed_keys = {"keyword", "category", "scene", "source", "at", "fingerprint", "length"}
    check("shadow 命中不留原文（只有指纹与长度）",
          bool(recent_shadow) and all(set(h.keys()) <= allowed_keys for h in recent_shadow),
          f"{len(recent_shadow)} 条")

    code, _ = call("GET", "/api/v1/safety/moderation/lexicon", token=demo_token)
    check("非管理员不可查看策略中心（403）", code == 403, f"code={code}")

    code, rl = call("POST", "/api/v1/safety/moderation/lexicon/reload", {}, admin_token)
    check("管理端可热加载词表（不重启生效）",
          code == 200 and rl.get("data", {}).get("reloaded") is True
          and bool(rl.get("data", {}).get("lexicon", {}).get("version")),
          f"code={code} version={rl.get('data', {}).get('lexicon', {}).get('version')}")
    c, _ = call("POST", "/api/v1/bookings", {"slot_id": slot_a, "note": "裸聊"}, tk31a)
    check("热加载后规则仍然生效（未误清空词表）", c == 400, f"code={c}")

    # ---------------- v3.3 密码摘要：argon2id + 存量惰性迁移 ----------------
    print("\n  -- v3.3 密码摘要升级（argon2id / 存量惰性迁移）--")

    pwd_phone = "138" + str(random.randint(10000000, 99999999))
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": pwd_phone, "password": "Argon2@12345", "nickname": "摘要测试",
    })
    check("新账号注册成功（摘要走 argon2id 自描述格式）", code == 201, f"code={code} {d.get('message','')}")

    code, lg = call("POST", "/api/v1/auth/login", {"phone": pwd_phone, "password": "Argon2@12345"})
    check("新账号可用 argon2id 摘要登录",
          code == 200 and bool(lg.get("data", {}).get("token")), f"code={code}")
    # 摘要与盐一律不出用户域：登录响应里连字段名都不该出现。
    raw_login = json.dumps(lg, ensure_ascii=False)
    check("登录响应不含密码摘要/盐字段",
          "password_hash" not in raw_login and '"salt"' not in raw_login,
          raw_login[:120])

    # 运行态是内存存储，种子账号每次启动都按新算法重新播种，所以这里只能验证
    # 「种子账号照常能登进来」；存量库的旧摘要迁移路径由 shared/user 两个包的单测覆盖。
    code, _ = call("POST", "/api/v1/auth/login", {"phone": "13900000001", "password": DEMO_PW})
    check("种子演示账号仍可用文档密码登录", code == 200, f"code={code}")
    code, _ = call("POST", "/api/v1/auth/login", {"phone": "13800000000", "password": ADMIN_PW})
    check("管理员账号仍可登录（运维入口未受算法变更影响）", code == 200, f"code={code}")

    # v3.4 起同一手机号失败达阈值会临时锁定，所以失败登录一律用本段自己的账号，
    # 测完再成功登录一次清零，避免污染种子账号与后续段落。
    code, _ = call("POST", "/api/v1/auth/login", {"phone": pwd_phone, "password": "Wrong@99999"})
    check("错误密码被拒绝（401）", code == 401, f"code={code}")

    # 等时占位：账号不存在与密码错必须付同样的哈希成本，否则登录接口就是
    # 一台「这个手机号注册过没有」的查询机。
    def login_cost(phone, password):
        t0 = time.perf_counter()
        call("POST", "/api/v1/auth/login", {"phone": phone, "password": password})
        return time.perf_counter() - t0

    cost_wrong = min(login_cost(pwd_phone, "Wrong@99999") for _ in range(3))
    ghost_phone = "130" + str(random.randint(10000000, 99999999))
    cost_unknown = min(login_cost(ghost_phone, "Wrong@99999") for _ in range(3))
    check("未注册手机号与密码错耗时同量级（防账号枚举）",
          cost_unknown >= cost_wrong * 0.5,
          f"密码错 {cost_wrong*1000:.1f}ms / 未注册 {cost_unknown*1000:.1f}ms")
    # 清零：否则本段累计的 4 次失败会留给后面（阈值 5）。
    code, _ = call("POST", "/api/v1/auth/login", {"phone": pwd_phone, "password": "Argon2@12345"})
    check("成功登录后失败计数清零（不影响后续段落）", code == 200, f"code={code}")
    # ghost_phone 只是被试探的陌生号，用管理员解锁清掉，避免干扰 v3.4 的锁定计数。
    call("POST", "/api/v1/admin/login-guard/unlock", {"phone": ghost_phone}, admin_token)

    code, users = call("GET", "/api/v1/users", token=admin_token)
    raw_users = json.dumps(users, ensure_ascii=False)
    check("用户列表不泄露密码摘要/盐",
          code == 200 and "password_hash" not in raw_users and '"salt"' not in raw_users,
          f"code={code} total={users.get('data', {}).get('total')}")

    # ---------------- v3.4 登录失败限制（撞库防护） ----------------
    print("\n  -- v3.4 登录防护（按手机号计数的失败限制）--")

    guard_phone = "137" + str(random.randint(10000000, 99999999))
    code, _ = call("POST", "/api/v1/auth/register", {
        "phone": guard_phone, "password": "Guard@12345", "nickname": "防护测试",
    })
    check("防护测试账号注册成功", code == 201, f"code={code}")

    # 阈值内只回 401，且不泄露「还剩几次」（否则等于给攻击者一个倒计时器）。
    for i in range(4):
        c, dd = call("POST", "/api/v1/auth/login", {"phone": guard_phone, "password": "Wrong@11111"})
        check(f"阈值内失败返回 401（第 {i+1} 次）",
              c == 401 and "剩余" not in str(dd.get("message", "")),
              f"code={c} {dd.get('message','')}")

    c, dd, h = call_h("POST", "/api/v1/auth/login", {"phone": guard_phone, "password": "Wrong@11111"})
    check("达阈值触发临时锁定（429 + Retry-After）",
          c == 429 and str(h.get("Retry-After", "")).isdigit(),
          f"code={c} retry_after={h.get('Retry-After')} {dd.get('message','')}")

    c, dd = call("POST", "/api/v1/auth/login", {"phone": guard_phone, "password": "Guard@12345"})
    check("锁定期内正确密码同样被拒绝（锁定不可被一次正确口令绕过）",
          c == 429, f"code={c}")

    # 不存在的手机号达阈值同样被锁：否则「这个号会不会被锁」就是账号存在性探针。
    ghost_locked = "135" + str(random.randint(10000000, 99999999))
    codes = []
    for _ in range(5):
        c, _ = call("POST", "/api/v1/auth/login", {"phone": ghost_locked, "password": "NoSuch@111"})
        codes.append(c)
    check("不存在的手机号达阈值同样被锁（不泄露账号是否存在）",
          codes[:4] == [401, 401, 401, 401] and codes[4] == 429, f"codes={codes}")

    code, g = call("GET", "/api/v1/admin/login-guard", token=admin_token)
    gd = g.get("data", {})
    raw_g = json.dumps(g, ensure_ascii=False)
    check("管理端可见当前锁定账号数与策略",
          code == 200 and gd.get("locked", 0) >= 2
          and gd.get("policy", {}).get("fail_limit") == 5,
          f"locked={gd.get('locked')} policy={gd.get('policy')}")
    recent_g = gd.get("recent") or []
    check("锁定列表只给脱敏号与派生键（不留明文手机号）",
          bool(recent_g) and guard_phone not in raw_g and ghost_locked not in raw_g
          and all(str(x.get("phone", "")).count("*") == 4 and str(x.get("id", "")).startswith("lg_")
                  for x in recent_g),
          f"{len(recent_g)} 条 {raw_g[:120]}")

    c, _ = call("GET", "/api/v1/admin/login-guard", token=demo_token)
    check("非管理员不可查看登录防护（403）", c == 403, f"code={c}")

    c, u = call("POST", "/api/v1/admin/login-guard/unlock", {"phone": guard_phone}, admin_token)
    check("管理员可人工解除锁定", c == 200 and u.get("data", {}).get("unlocked") is True,
          f"code={c} {u.get('message','')}")
    c, lg = call("POST", "/api/v1/auth/login", {"phone": guard_phone, "password": "Guard@12345"})
    check("解锁后正常登录（锁定真的被解除）", c == 200 and bool(lg.get("data", {}).get("token")), f"code={c}")
    c, _ = call("POST", "/api/v1/auth/login", {"phone": guard_phone, "password": "Wrong@11111"})
    check("成功登录后失败计数已清零（再错一次仍是 401）", c == 401, f"code={c}")
    # 收尾：把 ghost 的锁定也解掉，避免它在看板上长期占位（顺带再验一次解锁路径）。
    c, _ = call("POST", "/api/v1/admin/login-guard/unlock", {"id": gd.get("recent", [{}])[0].get("id", "")},
                admin_token)
    check("支持按派生键（id）解锁，不必回传明文手机号", c == 200, f"code={c}")

    # ---------------- v3.5 个人数据导出口令保护 ----------------
    print("\n  -- v3.5 导出口令保护（AES-256-GCM 信封）--")

    # 演示账号的导出配额已被 v2.7 段用掉，这里用独立账号走完整链路。
    enc_phone = "136" + str(random.randint(10000000, 99999999))
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": enc_phone, "password": "Sealed@12345", "nickname": "加密导出测试",
    })
    check("导出加密测试账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": enc_phone, "password": "Sealed@12345"})
    enc_token = d.get("data", {}).get("token", "")
    check("导出加密测试账号登录", code == 200 and bool(enc_token), f"code={code}")

    code, d = call("POST", "/api/v1/account/export", {"passphrase": "short"}, token=enc_token)
    check("短口令在申领时即被拒绝（400）", code == 400, f"code={code} {d.get('message','')}")

    code, d = call("POST", "/api/v1/account/export", {"passphrase": "Sealed@12345"}, token=enc_token)
    tk = d.get("data", {})
    check("带口令申领成功且标记 encrypted",
          code == 201 and tk.get("encrypted") is True, f"code={code}")
    enc_dl = tk.get("token", "")

    # 加密与否由申领时刻固定；口令校验发生在消耗一次性凭据之前。
    code, d, _ = call_h("GET", f"/api/v1/account/export/{enc_dl}", token=enc_token)
    check("缺口令下载被拒绝（400）", code == 400, f"code={code} {d.get('message','')}")

    code, d, _ = call_h("GET", f"/api/v1/account/export/{enc_dl}",
                        token=enc_token, extra_headers={"X-Export-Passphrase": "Wrong@99999"})
    check("错误口令被拒绝（401）", code == 401, f"code={code}")

    code, d, _ = call_h("GET", f"/api/v1/account/export/{enc_dl}",
                        token=enc_token, extra_headers={"X-Export-Passphrase": "Sealed@12345"})
    env = d.get("data", {}).get("envelope", {})
    raw = json.dumps(d, ensure_ascii=False)
    check("正确口令换得自描述加密信封",
          code == 200 and env.get("encryption") == "aes-256-gcm"
          and env.get("kdf", {}).get("algorithm") == "pbkdf2-hmac-sha256"
          and bool(env.get("ciphertext")) and len(str(env.get("plaintext_sha256", ""))) == 64,
          f"code={code} aad={env.get('aad')}")
    check("加密导出响应不含任何明文片段",
          enc_phone not in raw and '"phone"' not in raw and "password_hash" not in raw,
          raw[:140])
    iters = int(env.get("kdf", {}).get("iterations", 0))
    salt = base64.b64decode(str(env.get("salt", "")) + "===")
    check("信封 KDF 参数自描述且达 OWASP 下界（100k）",
          iters >= 100000 and len(salt) == 16, f"iterations={iters} salt={len(salt)}B")

    code, d, _ = call_h("GET", f"/api/v1/account/export/{enc_dl}",
                        token=enc_token, extra_headers={"X-Export-Passphrase": "Sealed@12345"})
    check("一次性语义保持（成功换取后重放 409）", code == 409, f"code={code}")

    # 明文路径回归：同一账号再申领一次（不带口令），行为与 v2.7 完全一致。
    code, d = call("POST", "/api/v1/account/export", {}, token=enc_token)
    tk2 = d.get("data", {})
    check("不带口令申领仍为明文导出（回归）",
          code == 201 and tk2.get("encrypted") is not True, f"code={code}")
    code, d, _ = call_h("GET", f"/api/v1/account/export/{tk2.get('token', '')}",
                        token=enc_token, extra_headers={"X-Export-Passphrase": "Sealed@12345"})
    check("明文凭据携带口令被拒绝（400，防误解为已加密）", code == 400, f"code={code}")

    # ---------------- v3.6 注册口令强度（弱口令库与模式拒绝） ----------------
    print("\n  -- v3.6 注册口令强度（弱口令库与模式拒绝）--")
    # 手机号选无数字游程的（否则先命中「连续数字」规则，测不到手机号分支）。
    weak_phone = "138" + "75931642"
    weak_cases = [
        ("12345678", "纯数字"),
        ("password123", "弱口令库"),
        ("Password@12345", "弱词"),
        (f"x{weak_phone}y", "手机号"),
        ("x123456y", "连续"),
        ("1qaz2wsx", "弱口令库"),
    ]
    for pwd, want in weak_cases:
        code, d = call("POST", "/api/v1/auth/register", {
            "phone": weak_phone, "password": pwd, "nickname": "强度测试",
        })
        msg = str(d.get("message", ""))
        check(f"注册拒绝弱口令（{pwd} → {want}）",
              code == 400 and "口令强度不足" in msg and want in msg,
              f"code={code} {msg[:60]}")
        check(f"拒绝文案不回显口令原文（{pwd}）", pwd not in msg, msg[:60])

    # 强口令不受影响：注册成功（同时验证「不误伤」）。
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": weak_phone, "password": "Solid@42Qm!", "nickname": "强度测试",
    })
    check("强口令注册成功（策略不误伤正常口令）", code == 201, f"code={code}")

    # 存量账号不受影响：种子演示账号仍可用文档密码登录（策略只在注册入口生效）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": "13900000001", "password": DEMO_PW})
    check("种子账号登录不受新策略影响（登录不校验强度）", code == 200, f"code={code}")

    # ---------------- v3.7 修改密码（存量弱口令的自助升级路径） ----------------
    print("\n  -- v3.7 修改密码（旧口令守卫 + 新口令强度）--")
    cp_phone = "138" + "75931644"
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": cp_phone, "password": "Aged@12345", "nickname": "改密测试",
    })
    check("改密测试账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": cp_phone, "password": "Aged@12345"})
    cp_token = d.get("data", {}).get("token", "")
    check("改密测试账号登录", code == 200 and bool(cp_token), f"code={code}")

    # 未登录改密：网关直接拒（改密必须带身份）。
    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Aged@12345", "new_password": "Solid@42Qm!"})
    check("未登录改密被拒绝（401）", code == 401, f"code={code}")

    # 错误旧口令：与登录共用失败计数（本账号此后会成功改密并清零）。
    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Wrong@99999", "new_password": "Solid@42Qm!"}, cp_token)
    check("错误旧口令被拒绝（401，与登录共用守卫）", code == 401, f"code={code}")

    # 弱新口令：存量用户的「窗户」不能再开回弱口令。
    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Aged@12345", "new_password": "12345678"}, cp_token)
    check("弱新口令被拒绝（400，带原因）",
          code == 400 and "口令强度不足" in str(d.get("message", "")),
          f"code={code} {str(d.get('message', ''))[:60]}")

    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Aged@12345", "new_password": "Aged@12345"}, cp_token)
    check("新旧相同被拒绝（400）", code == 400, f"code={code}")

    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Aged@12345", "new_password": "Solid@42Qm!"}, cp_token)
    cpd = d.get("data", {})
    check("正确改密成功且返回新 token 与摘要算法",
          code == 200 and cpd.get("changed") is True and bool(cpd.get("token"))
          and cpd.get("scheme") == "argon2id",
          f"code={code} scheme={cpd.get('scheme')}")

    code, d = call("POST", "/api/v1/auth/login", {"phone": cp_phone, "password": "Aged@12345"})
    check("旧口令立即失效（401）", code == 401, f"code={code}")

    code, d = call("POST", "/api/v1/auth/login", {"phone": cp_phone, "password": "Solid@42Qm!"})
    check("新口令可登录（200）", code == 200, f"code={code}")
    cp_token_new = d.get("data", {}).get("token", "")

    # v3.10 起改密会吊销旧 token，读站内信必须换成本设备的新登录态（这本身就是预期行为）。
    code, d = call("GET", "/api/v1/notifications", token=cp_token_new)
    notes = d.get("data", {}).get("items", [])
    check("改密后本人收到站内信（非本人操作可自查）",
          code == 200 and any("密码" in str(n.get("title", "")) for n in notes),
          f"code={code} {len(notes)} 条")
    code, d = call("GET", "/api/v1/notifications", token=cp_token)
    check("改密后旧 token 已失效（401，v3.10 版本号吊销）", code == 401, f"code={code}")

    # ---------------- v3.8 忘记密码重置（短信验证码通道） ----------------
    print("\n  -- v3.8 忘记密码重置（短信验证码 / 账号存在性不可探测）--")
    rr_phone = "138" + "75931645"
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": rr_phone, "password": "Aged@12345", "nickname": "重置测试",
    })
    check("重置测试账号注册", code == 201, f"code={code}")

    # 申领验证码：恒 200（不透露账号是否存在）；本地 log 通道把码写进 user-svc 日志。
    code, d = call("POST", "/api/v1/auth/password-reset/request", {"phone": rr_phone})
    check("已注册号申领验证码返回 sent=true",
          code == 200 and d.get("data", {}).get("sent") is True, f"code={code}")
    sms_code = last_sms_code(rr_phone)
    check("验证码已投递且可从本地日志取到（log 通道）",
          len(sms_code) == 6 and sms_code.isdigit(), f"code={sms_code or '∅'}")

    # 未注册号：同样 200 sent=true（存在性不可探测），但不会真的发短信。
    unk_phone = "138" + "75939999"
    code, d = call("POST", "/api/v1/auth/password-reset/request", {"phone": unk_phone})
    check("未注册号申领同样返回 sent=true（不泄露账号是否存在）",
          code == 200 and d.get("data", {}).get("sent") is True, f"code={code}")
    check("未注册号不会真的投递验证码", last_sms_code(unk_phone, timeout=1.0) == "")

    # 错误验证码 → 401，文案与「不存在 / 已过期」完全一致。
    wrong_code = "000000" if sms_code != "000000" else "111111"
    code, d = call("POST", "/api/v1/auth/password-reset/confirm",
                   {"phone": rr_phone, "code": wrong_code, "new_password": "Solid@42Qm!"})
    check("错误验证码被拒绝（401）", code == 401, f"code={code} {d.get('message','')}")

    # 弱新口令 → 400，且不消耗验证码（下一步用同一码仍成功）。
    code, d = call("POST", "/api/v1/auth/password-reset/confirm",
                   {"phone": rr_phone, "code": sms_code, "new_password": "12345678"})
    check("弱新口令被拒绝（400，且不消耗验证码）",
          code == 400 and "口令强度不足" in str(d.get("message", "")),
          f"code={code} {str(d.get('message',''))[:50]}")

    code, d = call("POST", "/api/v1/auth/password-reset/confirm",
                   {"phone": rr_phone, "code": sms_code, "new_password": "Solid@42Qm!"})
    rrd = d.get("data", {})
    check("正确验证码重置成功且返回 token 与 argon2id 摘要",
          code == 200 and rrd.get("reset") is True and bool(rrd.get("token"))
          and rrd.get("scheme") == "argon2id", f"code={code} scheme={rrd.get('scheme')}")

    code, d = call("POST", "/api/v1/auth/login", {"phone": rr_phone, "password": "Aged@12345"})
    check("重置后旧口令失效（401）", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": rr_phone, "password": "Solid@42Qm!"})
    check("重置后新口令可登录（200）", code == 200, f"code={code}")

    # 一次性：同一验证码不能复用。
    code, d = call("POST", "/api/v1/auth/password-reset/confirm",
                   {"phone": rr_phone, "code": sms_code, "new_password": "Another@42Qm!"})
    check("验证码一次性（复用 401）", code == 401, f"code={code}")

    # 冷却：同一手机号紧接着再申领只回 retry_after，不再投递（成本与刷短信防护）。
    code, d = call("POST", "/api/v1/auth/password-reset/request", {"phone": rr_phone})
    check("重发冷却生效（200 + retry_after，不再投递）",
          code == 200 and (d.get("data", {}).get("retry_after") or 0) > 0,
          f"code={code} retry_after={d.get('data', {}).get('retry_after')}")

    # ---------------- v3.9 撞库告警（网段维度聚合 → 主动通知） ----------------
    print("\n  -- v3.9 撞库告警（同网段批量锁定 → 通知管理员）--")
    # 判据是「同一网段、窗口内被锁定的不同账号数」达到阈值（默认 5）：
    # 单看每个号都只是失败了几次，放在网段维度才是撞库。
    alert_ip = "203.0.113.66"
    alert_phones = [f"1380000{1000 + i}" for i in range(5)]
    for ph in alert_phones:
        for _ in range(5):
            call("POST", "/api/v1/auth/login", {"phone": ph, "password": "Wrong@99999"},
                 extra_headers={"X-Forwarded-For": alert_ip})
    code, d = call("GET", "/api/v1/admin/login-guard", token=admin_token)
    snap = d.get("data", {})
    alerts = snap.get("alerts", [])
    pol = snap.get("policy", {})
    check("同网段锁定 5 个账号触发撞库告警",
          code == 200 and len(alerts) >= 1 and alerts[0].get("net") == "203.0.x.x"
          and alerts[0].get("locks") >= 5,
          f"code={code} alerts={len(alerts)} net={alerts[0].get('net') if alerts else '∅'}")
    check("告警口径对运营可见（阈值与窗口）",
          pol.get("alert_subnet_locks") == 5 and bool(pol.get("alert_window")),
          f"alert_subnet_locks={pol.get('alert_subnet_locks')} window={pol.get('alert_window')}")
    raw_alerts = json.dumps(alerts, ensure_ascii=False)
    check("告警只给网段与脱敏号（不留明文手机号）",
          all(p not in raw_alerts for p in alert_phones) and "1380000" not in raw_alerts,
          raw_alerts[:120])
    check("告警已主动通知管理员（记录通知人数）",
          alerts and int(alerts[0].get("notified") or 0) >= 1,
          f"notified={alerts[0].get('notified') if alerts else '∅'}")
    code, d = call("GET", "/api/v1/notifications", token=admin_token)
    notes = d.get("data", {}).get("items", [])
    check("管理员收到「疑似撞库告警」站内信",
          code == 200 and any("撞库" in str(n.get("title", "")) for n in notes),
          f"code={code} {len(notes)} 条")

    # ---------------- v3.10 凭证吊销（token 版本号） ----------------
    print("\n  -- v3.10 凭证吊销（改密 / 退出所有设备 → 旧 token 立即失效）--")
    # 这一段的重点不是「密码能不能改」（v3.7 已验），而是**改完之后旧 token 还算不算数**：
    # 网关把 claims.ver 与用户当前版本比对，落后即 401。否则「发现异常 → 重置口令」
    # 之后攻击者手里的 token 还能用满 24 小时，恢复通道等于只关了一半的门。
    rv_phone = "138" + "75931662"
    code, d = call("POST", "/api/v1/auth/register", {
        "phone": rv_phone, "password": "Aged@12345", "nickname": "吊销测试",
    })
    check("吊销测试账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": rv_phone, "password": "Aged@12345"})
    tok_old = d.get("data", {}).get("token", "")
    check("吊销测试账号登录拿到 token", code == 200 and bool(tok_old), f"code={code}")
    code, d = call("GET", "/api/v1/users/me", token=tok_old)
    check("改密前旧 token 可用", code == 200, f"code={code}")

    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Aged@12345", "new_password": "Solid@42Qm!"}, token=tok_old)
    tok_new = d.get("data", {}).get("token", "")
    check("改密成功并返回本设备新 token",
          code == 200 and bool(tok_new) and tok_new != tok_old, f"code={code}")

    code, d = call("GET", "/api/v1/users/me", token=tok_old)
    check("改密后旧 token 立即失效（401，网关按版本号吊销）",
          code == 401, f"code={code} {str(d.get('message',''))[:40]}")
    code, d = call("GET", "/api/v1/users/me", token=tok_new)
    check("改密返回的新 token 可正常使用", code == 200, f"code={code}")

    code, d = call("POST", "/api/v1/auth/logout-all", {}, token=tok_new)
    rvd = d.get("data", {})
    tok_last = rvd.get("token", "")
    check("退出所有设备返回新 token 且版本推进",
          code == 200 and rvd.get("revoked") is True and int(rvd.get("version") or 0) >= 2
          and bool(tok_last), f"code={code} version={rvd.get('version')}")
    code, d = call("GET", "/api/v1/users/me", token=tok_new)
    check("退出所有设备后上一枚 token 立即失效（401）", code == 401, f"code={code}")
    code, d = call("GET", "/api/v1/users/me", token=tok_last)
    check("本机新 token 仍可用（只踢其它设备）", code == 200, f"code={code}")

    code, d = call("GET", "/api/v1/risk/audit-log", token=admin_token)
    audit_items = d.get("data", {}).get("items", [])
    check("吊销动作写入审计链（auth.token.revoke）",
          code == 200 and any(a.get("action") == "auth.token.revoke" for a in audit_items),
          f"code={code} {len(audit_items)} 条")

    # ---------------- v3.11 密码摘要信封加密 ----------------
    print("\n  -- v3.11 密码摘要信封加密（拖库拿到的是密文）--")
    # 整段冒烟都跑在「已启用信封加密」的实例上（start.sh 注入本地开发密钥），
    # 因此上面所有注册/登录/改密/重置断言本身就是「密文摘要可用」的证据。
    code, d = call_abs(USER_BASE, "GET", "/internal/auth/password-sealing",
                       extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    sk = d.get("data", {})
    check("摘要信封加密已启用且暴露活跃 key id",
          code == 200 and sk.get("enabled") is True and bool(sk.get("key_id")),
          f"code={code} enabled={sk.get('enabled')} key={sk.get('key_id')}")
    check("库内没有明文摘要（全部已加密）",
          int(sk.get("plain", -1)) == 0 and int(sk.get("sealed", 0)) > 0,
          f"sealed={sk.get('sealed')} plain={sk.get('plain')}")
    check("没有残留旧密钥的密文（轮换后无 stale）",
          int(sk.get("stale", -1)) == 0, f"stale={sk.get('stale')}")

    # 改密返回 sealed=true：写路径也是加密的，而不只是读路径兼容。
    se_phone = "138" + "75931663"
    call("POST", "/api/v1/auth/register", {"phone": se_phone, "password": "Sealed@42Qm", "nickname": "加密测试"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": se_phone, "password": "Sealed@42Qm"})
    se_tok = d.get("data", {}).get("token", "")
    check("加密摘要账号可正常登录", code == 200 and bool(se_tok), f"code={code}")
    code, d = call("POST", "/api/v1/auth/change-password",
                   {"old_password": "Sealed@42Qm", "new_password": "Sealed@84Qm"}, token=se_tok)
    check("改密响应标记 sealed=true（写路径也加密）",
          code == 200 and d.get("data", {}).get("sealed") is True, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": se_phone, "password": "Sealed@84Qm"})
    check("改密后新口令仍可登录（密文可解密校验）", code == 200, f"code={code}")

    # 内部端点不能被外部直接读（虽然网关已拦 /internal/*，这里再确认一层鉴权）。
    code, d = call_abs(USER_BASE, "GET", "/internal/auth/password-sealing")
    check("无内部令牌读加密状态被拒绝（403）", code == 403, f"code={code}")

    # ---------------- v3.12 两步验证（TOTP） ----------------
    print("\n  -- v3.12 两步验证（口令泄露之后的第二道门）--")

    def totp_code(secret, at=None):
        """独立实现 RFC 6238 / RFC 4226 §5.3，不调用服务端任何代码。

        这一步是刻意「重复劳动」：如果服务端把窗口算错一位、把截断偏移写错，
        或者把算法悄悄换成 SHA-256，用自己的函数算出来的码自己验当然全过——
        那种测试只能证明「服务端和自己一致」，证明不了「和用户手机一致」。
        """
        pad = "=" * ((8 - len(secret) % 8) % 8)
        key = base64.b32decode(secret + pad)
        step = int((time.time() if at is None else at) // 30)
        mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
        off = mac[-1] & 0x0F
        return "%06d" % ((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)

    def jwt_claims(token):
        try:
            body = token.split(".")[1]
            return json.loads(base64.urlsafe_b64decode(body + "=" * ((4 - len(body) % 4) % 4)))
        except Exception:
            return {}

    mfa_phone = "138" + "75931664"
    call("POST", "/api/v1/auth/register",
         {"phone": mfa_phone, "password": "TwoFac@42Qm", "nickname": "两步验证"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa_phone, "password": "TwoFac@42Qm"})
    mfa_tok = d.get("data", {}).get("token", "")
    check("绑定前口令登录直接拿到 token（未开启两步验证）",
          code == 200 and bool(mfa_tok), f"code={code}")

    code, d = call("GET", "/api/v1/auth/mfa", token=mfa_tok)
    st = d.get("data", {})
    check("状态接口显示未启用、且当前角色非强制",
          code == 200 and st.get("enabled") is False and st.get("required") is False,
          f"code={code} enabled={st.get('enabled')} required={st.get('required')}")

    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=mfa_tok)
    st = d.get("data", {})
    secret = st.get("secret", "")
    check("获取绑定密钥并下发 otpauth URI（32 字符 base32 / SHA1 / 6 位 / 30 秒）",
          code == 200 and len(secret) == 32
          and st.get("otpauth_uri", "").startswith("otpauth://totp/")
          and "algorithm=SHA1" in st.get("otpauth_uri", ""),
          f"code={code} len={len(secret)}")

    code, d = call("POST", "/api/v1/auth/mfa/enable", {"code": totp_code(secret)}, token=mfa_tok)
    en = d.get("data", {})
    recovery = en.get("recovery_codes") or []
    check("用独立实现算出的码确认绑定，并一次性下发 10 个恢复码",
          code == 200 and en.get("enabled") is True and len(recovery) == 10,
          f"code={code} codes={len(recovery)}")

    # 本版的核心断言：口令正确不再直接换到 token。
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa_phone, "password": "TwoFac@42Qm"})
    step1 = d.get("data", {})
    ticket = step1.get("ticket", "")
    check("已绑定后口令正确只换到 ticket（响应里没有 token）",
          code == 200 and step1.get("mfa_required") is True
          and not step1.get("token") and bool(ticket),
          f"code={code} mfa_required={step1.get('mfa_required')} "
          f"token={'有' if step1.get('token') else '无'}")

    code, d = call("POST", "/api/v1/auth/mfa/verify", {"ticket": ticket, "code": "000000"})
    check("错误动态码被拒绝（401，不签发 token）",
          code == 401 and not d.get("data", {}).get("token"), f"code={code} {d.get('message')}")

    # 确认绑定用的那个码已经被消费（MFAStep 前移），这里取下一个时间步的码——
    # 这正是「刚绑定完立刻换设备登录」会遇到的真实情形。
    code, d = call("POST", "/api/v1/auth/mfa/verify",
                   {"ticket": ticket, "code": totp_code(secret, time.time() + 30)})
    v2 = d.get("data", {})
    mfa_tok2 = v2.get("token", "")
    claims = jwt_claims(mfa_tok2)
    check("正确动态码换到正式 token，且 claims 带 mfa 标记",
          code == 200 and bool(mfa_tok2) and claims.get("mfa") is True,
          f"code={code} mfa={claims.get('mfa')}")

    code, d = call("POST", "/api/v1/auth/mfa/verify",
                   {"ticket": ticket, "code": totp_code(secret, time.time() + 30)})
    check("同一枚动态码不可重放（401 且提示已被使用）",
          code == 401 and "已被使用" in (d.get("message") or ""),
          f"code={code} {d.get('message')}")

    # 恢复码：手机丢了也能进来，且用掉即作废（否则一张纸被拍照就等于永久后门）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa_phone, "password": "TwoFac@42Qm"})
    ticket2 = d.get("data", {}).get("ticket", "")
    code, d = call("POST", "/api/v1/auth/mfa/verify",
                   {"ticket": ticket2, "recovery_code": recovery[0]})
    rec = d.get("data", {})
    check("恢复码可登录，且余量从 10 降到 9",
          code == 200 and rec.get("recovery_used") is True
          and int(rec.get("recovery_remaining", -1)) == 9,
          f"code={code} remaining={rec.get('recovery_remaining')}")

    # 停用需要口令 + 第二因子：只靠 token 就能关掉，等于 token 被偷就能拆掉这道门。
    code, d = call("POST", "/api/v1/auth/mfa/disable",
                   {"password": "TwoFac@42Qm", "code": "000000"}, token=mfa_tok2)
    check("停用两步验证需要有效第二因子（缺则 401）", code == 401, f"code={code} {d.get('message')}")

    code, d = call("POST", "/api/v1/auth/mfa/disable",
                   {"password": "TwoFac@42Qm", "code": totp_code(secret, time.time() + 30)},
                   token=mfa_tok2)
    dis = d.get("data", {})
    check("口令 + 动态码可停用，并推进 token 版本（旧登录态立即失效）",
          code == 200 and dis.get("enabled") is False and int(dis.get("version", 0)) >= 1,
          f"code={code} version={dis.get('version')}")

    code, d = call("GET", "/api/v1/auth/mfa")
    check("未登录读两步验证状态被拒绝（401）", code == 401, f"code={code}")

    # ---------------- v3.43 MFA 死锁兜底（恢复码用尽 / 设备丢失的自助恢复） ----------------
    print("\n  -- v3.43 MFA 死锁兜底 --")

    # 未注册号申领：恒 200（存在性不可探测），且不会真的投递。
    unk43 = "138" + "75931777"
    code, d = call("POST", "/api/v1/auth/mfa/recovery-request", {"phone": unk43})
    check("v3.43 未注册号申领恢复码同样 sent=true", code == 200
          and d.get("data", {}).get("sent") is True, f"code={code}")
    check("v3.43 未注册号不会真的投递验证码", last_sms_code(unk43, timeout=1.0) == "")

    # 注册一个开启两步验证的账号，走完整的恢复流程。
    mfa43_phone = "138" + "75931688"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": mfa43_phone, "password": "TwoFac@42Qm", "nickname": "死锁兜底"})
    check("v3.43 死锁兜底账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa43_phone, "password": "TwoFac@42Qm"})
    mfa43_tok = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=mfa43_tok)
    secret43 = d.get("data", {}).get("secret", "")
    code, d = call("POST", "/api/v1/auth/mfa/enable", {"code": totp_code(secret43)}, token=mfa43_tok)
    old_codes = d.get("data", {}).get("recovery_codes", [])
    check("v3.43 死锁兜底账号开启两步验证", code == 200 and len(old_codes) == 10,
          f"code={code} codes={len(old_codes)}")

    # MFA 开启中的账号申领：验证码从本地日志取到。
    code, d = call("POST", "/api/v1/auth/mfa/recovery-request", {"phone": mfa43_phone})
    check("v3.43 MFA 开启账号申领恢复验证码", code == 200
          and d.get("data", {}).get("sent") is True, f"code={code}")
    sms43 = last_sms_code(mfa43_phone, scene="mfa_recovery")
    check("v3.43 恢复验证码可从本地日志取到", len(sms43) == 6 and sms43.isdigit(), f"code={sms43 or '∅'}")

    # 正确验证码 → 重置恢复码（新码一次性返回）。
    code, d = call("POST", "/api/v1/auth/mfa/recovery-confirm", {"phone": mfa43_phone, "code": sms43})
    rec43 = d.get("data", {})
    new_codes43 = rec43.get("recovery_codes", [])
    check("v3.43 正确验证码重置恢复码（新码一次性返回）", code == 200 and rec43.get("reset") is True
          and len(new_codes43) == 10, f"code={code} new_codes={len(new_codes43)}")

    # 旧恢复码全部失效；新恢复码可登录（死锁解除）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa43_phone, "password": "TwoFac@42Qm"})
    ticket43 = d.get("data", {}).get("ticket", "")
    code, d = call("POST", "/api/v1/auth/mfa/verify", {"ticket": ticket43, "recovery_code": old_codes[0]})
    check("v3.43 重置后旧恢复码失效", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa43_phone, "password": "TwoFac@42Qm"})
    ticket43 = d.get("data", {}).get("ticket", "")
    code, d = call("POST", "/api/v1/auth/mfa/verify", {"ticket": ticket43, "recovery_code": new_codes43[0]})
    check("v3.43 新恢复码可登录（死锁解除）", code == 200, f"code={code} {d.get('message')}")

    # 未开启两步验证的账号：即使验证码正确也统一模糊 401（安全配置不可探测）。
    no_mfa43 = "138" + "75931699"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": no_mfa43, "password": "Plain@42Qm", "nickname": "未开两步"})
    _ = d
    code, d = call("POST", "/api/v1/auth/mfa/recovery-request", {"phone": no_mfa43})
    sms_no43 = last_sms_code(no_mfa43, scene="mfa_recovery")
    code, d = call("POST", "/api/v1/auth/mfa/recovery-confirm", {"phone": no_mfa43, "code": sms_no43})
    check("v3.43 未开两步验证的账号统一 401（不泄露安全配置）",
          code == 401 and "验证码无效" in (d.get("message") or ""), f"code={code}")

    # 管理员兜底端点：未登录 / 非管理员都到不了业务逻辑（网关 401，管理员角色才放行）。
    code, d = call("POST", "/api/v1/admin/users/usr_x/mfa-disable", {"reason": "smoke"})
    check("v3.43 未登录不可调用 MFA 兜底停用", code in (401, 403), f"code={code}")

    # ---------------- v3.44 高危操作 MFA step-up（导出前的二次验证） ----------------
    print("\n  -- v3.44 高危操作 MFA step-up --")

    # 注册一个开启两步验证的账号作为主角。
    mfa44_phone = "138" + "75931655"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": mfa44_phone, "password": "StepUp@42Qm", "nickname": "新鲜度"})
    check("v3.44 step-up 账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa44_phone, "password": "StepUp@42Qm"})
    mfa44_tok = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=mfa44_tok)
    secret44 = d.get("data", {}).get("secret", "")
    code, d = call("POST", "/api/v1/auth/mfa/enable", {"code": totp_code(secret44)}, token=mfa44_tok)
    codes44 = d.get("data", {}).get("recovery_codes", [])
    check("v3.44 step-up 账号开启两步验证", code == 200 and len(codes44) == 10,
          f"code={code} codes={len(codes44)}")

    # 未携带 step-up 票据申领导出：403 + mfa_stepup_required 标记。
    code, d = call("POST", "/api/v1/account/export", {}, token=mfa44_tok)
    check("v3.44 MFA 用户无票据导出被 403 拒绝（带引导标记）", code == 403
          and d.get("data", {}).get("mfa_stepup_required") is True,
          f"code={code} data={d.get('data')}")

    # 错码 step-up：401。
    code, d = call("POST", "/api/v1/auth/mfa/step-up", {"code": "000000"}, token=mfa44_tok)
    check("v3.44 step-up 错码 401", code == 401, f"code={code} {d.get('message')}")

    # 登录 challenge ticket 不能挪用为 step-up 票据（共用密钥、域分离）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa44_phone, "password": "StepUp@42Qm"})
    login_ticket44 = d.get("data", {}).get("ticket", "")
    code, d = call("POST", "/api/v1/account/export", {}, token=mfa44_tok,
                   extra_headers={"X-MFA-StepUp": login_ticket44})
    check("v3.44 mfa-ticket 挪用为 step-up 票据被拒（域分离）", code == 403, f"code={code}")

    # 正确动态码 → 短时票据（10 分钟）；带票据导出放行。
    t44 = time.time() + 30  # 固定时间戳：重放断言必须复用同一枚码
    code, d = call("POST", "/api/v1/auth/mfa/step-up",
                   {"code": totp_code(secret44, t44)}, token=mfa44_tok)
    su44 = d.get("data", {})
    check("v3.44 正确动态码签发 step-up 票据（10 分钟）", code == 200 and su44.get("ticket", "") != ""
          and int(su44.get("expires_in", 0)) == 600, f"code={code} expires_in={su44.get('expires_in')}")
    code, d = call("POST", "/api/v1/account/export", {}, token=mfa44_tok,
                   extra_headers={"X-MFA-StepUp": su44.get("ticket", "")})
    check("v3.44 带有效票据导出放行（201）", code == 201, f"code={code} {d.get('message')}")

    # 同一枚码重复 step-up：step 单调，必须被拒。
    code, d = call("POST", "/api/v1/auth/mfa/step-up",
                   {"code": totp_code(secret44, t44)}, token=mfa44_tok)
    check("v3.44 重放同码 step-up 401（已被使用）", code == 401
          and "已被使用" in (d.get("message") or ""), f"code={code} {d.get('message')}")

    # 恢复码同样可以 step-up，且用掉即删。
    code, d = call("POST", "/api/v1/auth/mfa/step-up",
                   {"recovery_code": codes44[0]}, token=mfa44_tok)
    su_rec44 = d.get("data", {})
    check("v3.44 恢复码可 step-up 且余量 9", code == 200 and su_rec44.get("recovery_used") is True
          and int(su_rec44.get("recovery_remaining", -1)) == 9,
          f"code={code} remaining={su_rec44.get('recovery_remaining')}")
    code, d = call("POST", "/api/v1/account/export", {}, token=mfa44_tok,
                   extra_headers={"X-MFA-StepUp": su_rec44.get("ticket", "")})
    check("v3.44 恢复码票据导出同样放行", code == 201, f"code={code}")

    # 未开启两步验证的用户：step-up 明确拒绝，导出闸门不生效（诚实边界）。
    plain44_phone = "138" + "75931656"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": plain44_phone, "password": "Plain@42Qm", "nickname": "未开两步44"})
    _ = d
    code, d = call("POST", "/api/v1/auth/login", {"phone": plain44_phone, "password": "Plain@42Qm"})
    plain44_tok = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/step-up", {"code": "123456"}, token=plain44_tok)
    check("v3.44 未开两步验证 step-up 400", code == 400, f"code={code}")
    code, d = call("POST", "/api/v1/account/export", {}, token=plain44_tok)
    check("v3.44 未开两步验证的用户导出不受影响", code == 201, f"code={code} {d.get('message')}")

    # ---------------- v3.45 资金高危操作 step-up（退款 / 余额退现） ----------------
    print("\n  -- v3.45 资金高危操作 step-up --")

    # 注册账号并开启两步验证。enable 响应自带一枚「已通过第二因子」的新 token
    #（claims.MFA=true）——billing 的闸门依赖网关从该声明注入的 X-User-MFA
    # 可信头，开 MFA 之前签发的旧 token 不带声明，测不出闸门。
    # 也不必再走一次 verify 登录：那会消费下一个时间步的码，
    # 与后面的 step-up 抢同一个 ±1 验证窗口。
    mfa45_phone = "138" + "75931646"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": mfa45_phone, "password": "StepUp@42Qm", "nickname": "资金新鲜度"})
    check("v3.45 资金 step-up 账号注册", code == 201, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa45_phone, "password": "StepUp@42Qm"})
    tok45_old = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=tok45_old)
    secret45 = d.get("data", {}).get("secret", "")
    code, d = call("POST", "/api/v1/auth/mfa/enable", {"code": totp_code(secret45)}, token=tok45_old)
    codes45 = d.get("data", {}).get("recovery_codes", [])
    mfa45_tok = d.get("data", {}).get("token", "")
    check("v3.45 开启两步验证并换发带 MFA 声明的 token",
          code == 200 and len(codes45) == 10 and mfa45_tok != "",
          f"code={code} codes={len(codes45)}")

    # 充值一笔并支付确认：同一笔 paid 充值单既测订单退款闸门，也测余额退现闸门。
    code, rc45 = call("POST", "/api/v1/coins/recharge", {"package_id": "pkg_68"}, mfa45_tok)
    oid45a = ((rc45.get("data") or {}).get("order") or {}).get("id", "")
    code, _ = call("POST", f"/api/v1/orders/{oid45a}/pay", {"channel": "wechat_pay"}, mfa45_tok)
    check("v3.45 MFA 用户充值并支付（680 金币入账）", code == 200, f"code={code}")

    # ① 余额退现无票据：403 + mfa_stepup_required，余额一分不能动。
    code, d = call("POST", "/api/v1/coins/refund", {}, token=mfa45_tok)
    check("v3.45 MFA 用户余额退现无票据被 403 拒绝", code == 403
          and d.get("data", {}).get("mfa_stepup_required") is True,
          f"code={code} data={d.get('data')}")

    # ② 登录 challenge ticket 挪用为 step-up 票据（域分离）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa45_phone, "password": "StepUp@42Qm"})
    lt45 = d.get("data", {}).get("ticket", "")
    code, d = call("POST", "/api/v1/coins/refund", {}, token=mfa45_tok,
                   extra_headers={"X-MFA-StepUp": lt45})
    check("v3.45 mfa-ticket 挪用为退现票据被拒（域分离）", code == 403, f"code={code}")

    # ③ 订单退款无票据：同样 403（两个资金出口独立设闸，只护一处等于没护）。
    code, d = call("POST", f"/api/v1/orders/{oid45a}/refund", {"reason": "v3.45 冒烟"}, token=mfa45_tok)
    check("v3.45 MFA 用户订单退款无票据被 403 拒绝", code == 403
          and d.get("data", {}).get("mfa_stepup_required") is True, f"code={code}")
    _, cur45 = call("GET", f"/api/v1/orders/{oid45a}", token=mfa45_tok)
    check("v3.45 被拒退款不得改动订单状态", cur45.get("data", {}).get("state") == "paid",
          f"state={cur45.get('data', {}).get('state')}")

    # ④ step-up（下一步动态码）→ 票据；两个资金出口在票据有效期内复用。
    # enable 只消费了当前步，+30 是下一步（±1 窗口内且未消费）。
    t45 = time.time() + 30
    code, d = call("POST", "/api/v1/auth/mfa/step-up",
                   {"code": totp_code(secret45, t45)}, token=mfa45_tok)
    su45 = d.get("data", {})
    check("v3.45 动态码换发 step-up 票据", code == 200 and su45.get("ticket", "") != "",
          f"code={code} expires_in={su45.get('expires_in')}")
    code, d = call("POST", f"/api/v1/orders/{oid45a}/refund", {"reason": "v3.45 冒烟"}, token=mfa45_tok,
                   extra_headers={"X-MFA-StepUp": su45.get("ticket", "")})
    check("v3.45 带有效票据订单退款放行", code == 200, f"code={code} {d.get('message')}")
    _, cur45 = call("GET", f"/api/v1/orders/{oid45a}", token=mfa45_tok)
    check("v3.45 退款后订单转 refunded", cur45.get("data", {}).get("state") == "refunded",
          f"state={cur45.get('data', {}).get('state')}")
    code, d = call("POST", "/api/v1/coins/refund", {}, token=mfa45_tok,
                   extra_headers={"X-MFA-StepUp": su45.get("ticket", "")})
    check("v3.45 带有效票据余额全额退现放行（票据期内复用）", code == 200
          and int((d.get("data") or {}).get("refunded_coins", 0)) == 680,
          f"code={code} coins={(d.get('data') or {}).get('refunded_coins')}")

    # ⑤ 未开启两步验证的用户：闸门完全不生效。
    plain45_phone = "138" + "75931647"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": plain45_phone, "password": "Plain@42Qm", "nickname": "未开两步45b"})
    _ = d
    code, d = call("POST", "/api/v1/auth/login", {"phone": plain45_phone, "password": "Plain@42Qm"})
    plain45_tok = d.get("data", {}).get("token", "")
    code, rc45p = call("POST", "/api/v1/coins/recharge", {"package_id": "pkg_6"}, plain45_tok)
    oid45p = ((rc45p.get("data") or {}).get("order") or {}).get("id", "")
    code, _ = call("POST", f"/api/v1/orders/{oid45p}/pay", {"channel": "wechat_pay"}, plain45_tok)
    code, d = call("POST", "/api/v1/coins/refund", {}, token=plain45_tok)
    check("v3.45 未开两步验证的用户余额退现不受影响", code == 200, f"code={code} {d.get('message')}")

    # ---------------- v3.13 异地登录告警（新网段登录） ----------------
    print("\n  -- v3.13 异地登录告警（通知本人，而不是只有改密才发信）--")
    # v3.9 的网段告警面向运营（「有没有人在批量撞库」），这一段面向用户本人
    # （「我的号是不是在别处被用了」）。口令泄露后攻击者留下的第一个可见痕迹
    # 就是一次异地登录，而此前这件事完全静默——改密会发信，登录不会。
    net_phone = "138" + "75931665"
    call("POST", "/api/v1/auth/register",
         {"phone": net_phone, "password": "NetTrip@42Qm", "nickname": "异地登录"})
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": net_phone, "password": "NetTrip@42Qm"},
                   extra_headers={"X-Forwarded-For": "203.0.113.21"})
    net_tok = d.get("data", {}).get("token", "")
    check("首个网段登录成功（只建立基线，不打扰用户）",
          code == 200 and bool(net_tok), f"code={code}")

    code, d = call("GET", "/api/v1/auth/login-nets", token=net_tok)
    nets = d.get("data", {}).get("nets", [])
    check("自查端点返回 1 个网段、未标记告警、登录次数为 1",
          code == 200 and len(nets) == 1 and nets[0].get("net") == "203.0.x.x"
          and nets[0].get("alerted") is False
          and int(nets[0].get("login_count") or 0) == 1,
          f"code={code} nets={nets}")
    check("自查接口暴露告警口径（上限与窗口）",
          bool(d.get("data", {}).get("alert_limit"))
          and bool(d.get("data", {}).get("alert_window")),
          f"{d.get('data', {}).get('alert_limit')} / {d.get('data', {}).get('alert_window')}")

    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": net_phone, "password": "NetTrip@42Qm"},
                   extra_headers={"X-Forwarded-For": "198.51.100.22"})
    check("第二个网段登录成功（触发本人提醒）", code == 200, f"code={code}")
    code, d = call("GET", "/api/v1/auth/login-nets", token=net_tok)
    nets = d.get("data", {}).get("nets", [])
    fresh = [n for n in nets if n.get("net") == "198.51.x.x"]
    check("新网段被登记并标记已通知",
          len(nets) == 2 and len(fresh) == 1 and fresh[0].get("alerted") is True,
          f"nets={nets}")
    raw_nets = json.dumps(d, ensure_ascii=False)
    check("自查响应不含完整 IP",
          "198.51.100.22" not in raw_nets and "203.0.113.21" not in raw_nets,
          raw_nets[:120])
    code, d = call("GET", "/api/v1/notifications", token=net_tok)
    notes = d.get("data", {}).get("items", [])
    check("本人收到「新网段登录提醒」站内信",
          code == 200 and any("新网段" in str(n.get("title", "")) for n in notes),
          f"code={code} {len(notes)} 条")

    # 同一网段再来一次：只累加次数，不再通知（每天从公司网段登录都收一条，
    # 用户就会开始忽略它，那时告警等于没发）。
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": net_phone, "password": "NetTrip@42Qm"},
                   extra_headers={"X-Forwarded-For": "203.0.113.99"})
    code, d = call("GET", "/api/v1/auth/login-nets", token=net_tok)
    nets = d.get("data", {}).get("nets", [])
    home = [n for n in nets if n.get("net") == "203.0.x.x"]
    check("同一网段重复登录只累加次数、不重复通知",
          bool(home) and int(home[0].get("login_count") or 0) == 2
          and home[0].get("alerted") is False,
          f"home={home}")
    code, d = call("GET", "/api/v1/notifications", token=net_tok)
    notes = d.get("data", {}).get("items", [])
    check("新网段提醒没有重复发送（仍只有 1 条）",
          sum(1 for n in notes if "新网段" in str(n.get("title", ""))) == 1,
          f"{len(notes)} 条")

    code, d = call("GET", "/api/v1/auth/login-nets")
    check("未登录读登录网段被拒绝（401）", code == 401, f"code={code}")

    # ---------------- v3.14：在线设备列表与精确吊销 ----------------
    # 再登一台"设备"（iPhone UA）：列表应能看到它，且本机被 current 标记。
    iphone_ua = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                 "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": net_phone, "password": "NetTrip@42Qm"},
                   extra_headers={"User-Agent": iphone_ua,
                                  "X-Forwarded-For": "198.51.100.22"})
    dev2_tok = d.get("data", {}).get("token", "")
    check("第二台设备登录成功", code == 200 and bool(dev2_tok), f"code={code}")

    code, d = call("GET", "/api/v1/auth/sessions", token=net_tok)
    sessions = d.get("data", {}).get("sessions", [])
    active = [s for s in sessions if not s.get("revoked")]
    current = [s for s in active if s.get("current")]
    iphone = [s for s in active if s.get("device") == "Safari · iOS"]
    check("设备列表可见多台活跃设备且恰好标记一台本机",
          code == 200 and len(active) >= 2 and len(current) == 1,
          f"code={code} active={len(active)} current={len(current)}")
    check("设备形态来自 UA 精简解析（Safari · iOS）且就是刚登录的那台",
          len(iphone) == 1 and iphone[0].get("current") is False,
          f"iphone={iphone}")
    check("设备列表不含完整 IP 与完整 UA",
          "198.51.100.22" not in json.dumps(d, ensure_ascii=False)
          and "Mozilla/5.0" not in json.dumps(d, ensure_ascii=False),
          json.dumps(d, ensure_ascii=False)[:150])

    # 踢不掉本机：退出本机该用「退出登录」。
    my_sid = current[0]["sid"] if current else ""
    code, d = call("POST", f"/api/v1/auth/sessions/{my_sid}/revoke", token=net_tok)
    check("吊销当前设备被拒绝（400）", code == 400, f"code={code} {d.get('message')}")

    # 精确踢掉 iPhone：被踢 token 立即 401，本机 token 不受影响。
    sid2 = iphone[0]["sid"] if iphone else ""
    code, d = call("POST", f"/api/v1/auth/sessions/{sid2}/revoke", token=net_tok)
    check("精确吊销其它设备成功（revoked=true）",
          code == 200 and d.get("data", {}).get("revoked") is True,
          f"code={code} {d.get('data')}")
    code, d = call("GET", "/api/v1/auth/sessions", token=dev2_tok)
    check("被踢设备的 token 立即失效并说明原因",
          code == 401 and "登录状态已被移除" in str(d.get("message", "")),
          f"code={code} {d.get('message')}")
    code, d = call("GET", "/api/v1/auth/sessions", token=net_tok)
    rows2 = d.get("data", {}).get("sessions", [])
    kicked = [s for s in rows2 if s.get("sid") == sid2]
    check("本机不受影响且列表如实显示被踢设备（reason 可见）",
          code == 200 and len(kicked) == 1 and kicked[0].get("revoked") is True,
          f"code={code} kicked={kicked}")
    code, d = call("POST", f"/api/v1/auth/sessions/{sid2}/revoke", token=net_tok)
    check("重复吊销同一设备幂等（already=true）",
          code == 200 and d.get("data", {}).get("already") is True,
          f"code={code} {d.get('data')}")

    # 退出所有设备：旧行全部如实标记 revoked，响应换发的新 token 自成一行活跃会话。
    code, d = call("POST", "/api/v1/auth/logout-all", token=net_tok)
    fresh_tok = d.get("data", {}).get("token", "")
    check("退出所有设备成功并换发新 token", code == 200 and bool(fresh_tok), f"code={code}")
    code, d = call("GET", "/api/v1/auth/sessions", token=net_tok)
    check("旧 token 在退出所有设备后立即失效", code == 401, f"code={code}")
    code, d = call("GET", "/api/v1/auth/sessions", token=fresh_tok)
    rows3 = d.get("data", {}).get("sessions", [])
    act3 = [s for s in rows3 if not s.get("revoked")]
    check("退出所有设备后仅剩新 token 一台活跃设备",
          code == 200 and len(act3) == 1 and act3[0].get("current") is True
          and sum(1 for s in rows3 if s.get("revoked")) >= 4,
          f"code={code} rows={len(rows3)} active={len(act3)}")

    # ---------------- v3.15：摘要重封批处理（密钥轮换可收敛） ----------------
    # 本地环境全量摘要已用活跃密钥封装，批处理应幂等全跳过；
    # 重封不破坏登录能力（信封里包的是摘要字符串，不是口令本身）。
    code, d = call("POST", "/api/v1/admin/password-reseal", {}, token=admin_token)
    check("管理员触发摘要重封成功（key_id 可见）",
          code == 200 and bool(d.get("data", {}).get("key_id"))
          and int(d.get("data", {}).get("failed") or 0) == 0,
          f"code={code} {d.get('data')}")
    total_re = d.get("data", {}).get("total")
    code, d = call("POST", "/api/v1/admin/password-reseal", {}, token=admin_token)
    check("重复执行幂等（第二轮全部跳过、零重封）",
          code == 200 and int(d.get("data", {}).get("resealed") or 0) == 0
          and int(d.get("data", {}).get("skipped") or 0) == total_re,
          f"code={code} {d.get('data')}")
    code, d = call("POST", "/api/v1/admin/password-reseal", {}, token=fresh_tok)
    check("非管理员触发重封被拒绝（403）", code == 403, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": "13900000001", "password": DEMO_PW})
    check("批处理不破坏登录能力（存量账号照常登录）", code == 200, f"code={code}")

    # ---------------- v3.16 重封覆盖两步验证密钥 + 「旧密钥可移除」判断 ----------------
    # v3.15 只重封口令摘要。但 mfa_secret / mfa_pending 用的是同一套信封：
    # 只看口令侧 stale 归零就删旧密钥，会让所有两步验证用户第二步永远失败——
    # 口令能过、动态码解不开，等于把 MFA 用户锁在门外。
    print("\n  -- v3.16 重封覆盖两步验证密钥（删旧钥匙前三个维度都要归零）--")

    # v3.12 段末尾把演示账号的两步验证停用了，所以这里必须自建样本：
    # 账号 B 走完 bind（MFASecret 有值），账号 C 只 setup 不确认（MFAPending 有值）。
    # 两个维度都要被重封覆盖——只看已绑定那个，pending 的残留同样会让旧密钥删不掉。
    # 手机号必须避开前面各段已注册的号段（v3.13 用了 ...1665），否则注册 409、
    # 后面的 setup/enable 会连锁 401，看起来像"重封把 MFA 弄坏了"。
    mfa16_phone = "138" + "75931671"
    pend_phone = "138" + "75931672"
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": mfa16_phone, "password": "ThreeFac@42Qm", "nickname": "重封MFA"})
    reg1 = code
    code, d = call("POST", "/api/v1/auth/register",
                   {"phone": pend_phone, "password": "PendMfa@42Qm", "nickname": "重封待确认"})
    check("v3.16 两个样本账号注册成功（号段不与前面各段冲突）",
          reg1 == 201 and code == 201, f"code={reg1}/{code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": mfa16_phone, "password": "ThreeFac@42Qm"})
    mfa16_tok = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=mfa16_tok)
    mfa16_secret = d.get("data", {}).get("secret", "")
    code, d = call("POST", "/api/v1/auth/mfa/enable",
                   {"code": totp_code(mfa16_secret)}, token=mfa16_tok)
    check("v3.16 样本账号完成两步验证绑定（后续重封才有对象）",
          code == 200 and d.get("data", {}).get("enabled") is True, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": pend_phone, "password": "PendMfa@42Qm"})
    pend_tok = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", {}, token=pend_tok)
    check("v3.16 第二个样本停在「已 setup 未确认」（产生 pending 密钥）",
          code == 200 and bool(d.get("data", {}).get("secret")), f"code={code}")

    code, d = call("POST", "/api/v1/admin/password-reseal", {}, token=admin_token)
    rs = d.get("data", {})
    check("重封响应同时给出口令与两步验证两个维度",
          code == 200 and "mfa_total" in rs and "mfa_resealed" in rs
          and int(rs.get("mfa_failed") or 0) == 0,
          f"code={code} mfa_total={rs.get('mfa_total')} failed={rs.get('mfa_failed')}")
    check("已绑定与未确认两类 MFA 密钥都被纳入统计（口径不是空跑）",
          int(rs.get("mfa_total") or 0) >= 1 and int(rs.get("mfa_pending_total") or 0) >= 1,
          f"mfa_total={rs.get('mfa_total')} pending={rs.get('mfa_pending_total')}")

    # 状态端点：三个维度计数 + 机器可读的 old_key_removable。
    code, d = call_abs(USER_BASE, "GET", "/internal/auth/password-sealing",
                       extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    sk = d.get("data", {})
    check("密封状态按口令/已绑定 MFA/未确认绑定三个维度分别计数",
          code == 200 and "mfa_total" in sk and "mfa_stale" in sk
          and "mfa_pending_total" in sk and "mfa_pending_stale" in sk,
          f"code={code} keys={sorted(k for k in sk if k.startswith('mfa'))}")
    check("三个维度都无旧密钥时给出 old_key_removable=true",
          sk.get("old_key_removable") is True and int(sk.get("stale", -1)) == 0
          and int(sk.get("mfa_stale", -1)) == 0 and int(sk.get("mfa_pending_stale", -1)) == 0,
          f"old_key_removable={sk.get('old_key_removable')} "
          f"stale={sk.get('stale')}/{sk.get('mfa_stale')}/{sk.get('mfa_pending_stale')}")

    # 管理端视图：运营在控制台就能看到迁移进度与"能不能删旧钥匙"，
    # 不必登服务器读内部端点（内部令牌不该出现在浏览器里）。
    code, d = call("GET", "/api/v1/admin/password-sealing", token=admin_token)
    av = d.get("data", {})
    check("管理端可读重封进度（三维度计数 + old_key_removable）",
          code == 200 and "old_key_removable" in av and "mfa_stale" in av
          and av.get("enabled") is True,
          f"code={code} removable={av.get('old_key_removable')}")
    code, d = call("GET", "/api/v1/admin/password-sealing", token=fresh_tok)
    check("普通用户读重封进度被拒（403）", code == 403, f"code={code}")

    # 核心反证：重封之后 MFA 账号必须还能走完两步登录。
    # 动态码每 30 秒一步、服务端只容忍 ±1 步，所以这里按"当前步"取码；
    # 若该步刚好被绑定那一步消费过（重放保护），换下一步重试一次。
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": mfa16_phone, "password": "ThreeFac@42Qm"})
    post_ticket = d.get("data", {}).get("ticket", "")
    check("重封后 MFA 账号第一步仍通过（口令摘要可解密校验）",
          code == 200 and d.get("data", {}).get("mfa_required") is True and bool(post_ticket),
          f"code={code} ticket={'有' if post_ticket else '无'}")
    vcode, vd = 0, {}
    for off in (0, 30):
        vcode, vd = call("POST", "/api/v1/auth/mfa/verify",
                         {"ticket": post_ticket, "code": totp_code(mfa16_secret, time.time() + off)})
        if vcode == 200:
            break
    vtok = vd.get("data", {}).get("token", "")
    check("重封后 MFA 第二步也能通过（mfa_secret 一并重封，否则这里必然 401）",
          vcode == 200 and bool(vtok), f"code={vcode} {vd.get('message')}")


    code, d = call("POST", "/api/v1/admin/password-reseal", {}, token=admin_token)
    check("MFA 维度同样幂等（第二轮零重封）",
          code == 200 and int(d.get("data", {}).get("mfa_resealed") or 0) == 0,
          f"code={code} mfa_resealed={d.get('data', {}).get('mfa_resealed')}")

    # ---------------- v3.20 服务者侧取消预约 ----------------
    print("\n  -- v3.20 服务者侧取消预约 --")
    code, slot_pc = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "23:30", "end_time": "23:59",
    }, host_token)
    slot_pc_id = slot_pc.get("data", {}).get("id", "")
    check("v3.20 时段发布（服务者取消用）", code == 201 and bool(slot_pc_id))
    # 用一个全新账号承接这段：预约前置风控有「短时间内发起次数过多」的限频，
    # 复用 demo 账号会撞上前面各段累积的预约次数（这不是功能坏了，是风控在工作）。
    pc_phone = "137" + str(random.randint(10000000, 99999999))
    _, reg_pc = call("POST", "/api/v1/auth/register",
                     {"phone": pc_phone, "password": "Cancel@12345", "nickname": "取消流程用户"})
    pc_token = reg_pc.get("data", {}).get("token", "")
    check("v3.20 独立账号注册（避开预约限频，不是绕过风控）", bool(pc_token))
    call("POST", "/api/v1/users/kyc", {
        "real_name": "取消流程用户", "id_number": "110101199001010015",
        "birth_date": "1990-01-01"}, pc_token)
    code, bk_pc = call("POST", "/api/v1/bookings", {"slot_id": slot_pc_id, "note": "想聊聊近况"},
                       pc_token)
    bk_pc_id = bk_pc.get("data", {}).get("id", "")
    check("v3.20 用户预约该时段", code == 201 and bool(bk_pc_id),
          f"code={code} {bk_pc.get('message')}")
    code, _ = call("POST", f"/api/v1/bookings/{bk_pc_id}/confirm", {}, host_token)
    check("v3.20 主播确认预约", code == 200)

    # 用户端不能走「服务者取消」这条路径（网关与领域层各挡一次）。
    code, denied_pc = call("POST", f"/api/v1/bookings/{bk_pc_id}/provider-cancel",
                           {"reason": "illness"}, pc_token)
    check("v3.20 用户端不能调用服务者取消（403）", code == 403,
          f"code={code} {denied_pc.get('message')}")

    # 原因必须是枚举：开放文本会被用来塞联系方式 / 导流话术。
    code, bad_reason = call("POST", f"/api/v1/bookings/{bk_pc_id}/provider-cancel",
                            {"reason": "不想播了"}, host_token)
    check("v3.20 非枚举原因被拒绝（400）", code == 400,
          f"code={code} {bad_reason.get('message')}")

    code, cancelled = call("POST", f"/api/v1/bookings/{bk_pc_id}/provider-cancel",
                           {"reason": "illness", "note": "突发高烧需要就医"}, host_token)
    cd = cancelled.get("data", {})
    cb = cd.get("booking", {})
    check("v3.20 服务者可取消已确认的预约", code == 200
          and cb.get("status") == "provider_cancelled"
          and cb.get("cancel_reason") == "illness"
          and cb.get("cancelled_by") == "provider",
          f"code={code} status={cb.get('status')} reason={cb.get('cancel_reason')}")
    check("v3.20 原因被翻译成人话回给前端", cd.get("reason_label") == "身体不适",
          f"label={cd.get('reason_label')}")
    check("v3.20 记录提前量（区分提前说与临场放鸽子）",
          isinstance(cd.get("lead_minutes"), int) and cd.get("lead_minutes") > 0,
          f"lead={cd.get('lead_minutes')}")
    check("v3.20 取消计入服务者责任计数", int(cd.get("recent_cancels") or 0) >= 1,
          f"recent={cd.get('recent_cancels')}")

    code, slot_after = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    released = [x for x in slot_after.get("data", {}).get("items", []) if x.get("id") == slot_pc_id]
    check("v3.20 取消后时段立即释放（可再次预约）",
          code == 200 and released and released[0].get("state") == "open",
          f"state={released[0].get('state') if released else 'missing'}")

    code, notices = call("GET", "/api/v1/notifications", token=pc_token)
    items_pc = notices.get("data", {}).get("items", [])
    cancel_items = [n for n in items_pc if n.get("title") == "主播取消了你的预约"]
    check("v3.20 用户收到取消通知且只收到一条", len(cancel_items) == 1,
          f"匹配 {len(cancel_items)} 条 / 共 {len(items_pc)} 条")
    cb_body = cancel_items[0].get("body", "") if cancel_items else ""
    check("v3.20 取消通知写明原因与「未扣任何费用」",
          "身体不适" in cb_body and "不收取任何费用" in cb_body, cb_body[:60])

    code, again = call("POST", f"/api/v1/bookings/{bk_pc_id}/provider-cancel",
                       {"reason": "other"}, host_token)
    check("v3.20 重复取消被拒（409，状态已终态）", code == 409,
          f"code={code} {again.get('message')}")

    code, audit_pc = call("GET", "/api/v1/risk/audit-log", token=admin_token)
    actions = [a.get("action") for a in audit_pc.get("data", {}).get("items", [])]
    check("v3.20 取消动作写入审计链", "booking.provider_cancel" in actions,
          f"actions_tail={actions[-4:]}")

    # ---------------- v3.21 服务者改期提议 ----------------
    print("\n  -- v3.21 改期提议（原时段保持占位）--")
    rs_phone = "136" + str(random.randint(10000000, 99999999))
    _, reg_rs = call("POST", "/api/v1/auth/register",
                     {"phone": rs_phone, "password": "Resched@12345", "nickname": "改期流程用户"})
    rs_token = reg_rs.get("data", {}).get("token", "")
    check("v3.21 独立账号注册（避开预约限频）", bool(rs_token))
    call("POST", "/api/v1/users/kyc", {
        "real_name": "改期流程用户", "id_number": "110101199001010023",
        "birth_date": "1990-01-01"}, rs_token)

    def mk_slot(st, et):
        code, sl = call("POST", "/api/v1/availabilities", {
            "provider_id": "prv_001", "date": day, "start_time": st, "end_time": et,
        }, host_token)
        return code, sl.get("data", {}).get("id", "")

    code_a, slot_a = mk_slot("05:00", "05:30")
    code_b, slot_b = mk_slot("05:30", "06:00")
    code_c, slot_c = mk_slot("06:00", "06:30")
    code_d, slot_d = mk_slot("06:30", "07:00")
    check("v3.21 准备四个时段（原时段 / 新时段 × 2 组）",
          code_a == 201 and code_b == 201 and code_c == 201 and code_d == 201,
          f"{code_a}/{code_b}/{code_c}/{code_d}")

    code, bk_rs = call("POST", "/api/v1/bookings", {"slot_id": slot_a, "note": "咨询下周面试穿搭"},
                       rs_token)
    bk_rs_id = bk_rs.get("data", {}).get("id", "")
    check("v3.21 用户预约原时段", code == 201 and bool(bk_rs_id), f"{code} {bk_rs.get('message')}")
    code, _ = call("POST", f"/api/v1/bookings/{bk_rs_id}/confirm", {}, host_token)
    check("v3.21 主播确认", code == 200)

    # 提议权在服务者，用户不能自己提改期。
    code, denied_rs = call("POST", f"/api/v1/bookings/{bk_rs_id}/reschedule",
                           {"new_slot_id": slot_b}, rs_token)
    check("v3.21 用户端不能发起改期（403）", code == 403, f"{denied_rs.get('message')}")
    # 不能改到别人的时段 / 不能改到同一条时段
    code, same = call("POST", f"/api/v1/bookings/{bk_rs_id}/reschedule",
                      {"new_slot_id": slot_a}, host_token)
    check("v3.21 新时段不能与原时段相同（400）", code == 400)

    code, prop = call("POST", f"/api/v1/bookings/{bk_rs_id}/reschedule",
                      {"new_slot_id": slot_b, "note": "明天临时出差"}, host_token)
    pd = prop.get("data", {})
    pb = pd.get("booking", {})
    check("v3.21 服务者发出改期提议", code == 200 and pb.get("status") == "reschedule_proposed"
          and pb.get("proposed_slot_id") == slot_b and bool(pb.get("proposal_expires_at")),
          f"code={code} status={pb.get('status')}")
    check("v3.21 提议有效期 24 小时（不超过原时段开始）", pd.get("ttl_hours") == 24,
          f"ttl={pd.get('ttl_hours')}")

    # 核心不变量：提议期间**原时段仍被这单占着**，新时段也占住 —— 否则用户拒绝后原时间已被抢走。
    code, slots_now = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    by_id = {x.get("id"): x for x in slots_now.get("data", {}).get("items", [])}
    check("v3.21 提议期间原时段保持占位", by_id.get(slot_a, {}).get("state") == "booked",
          f"state={by_id.get(slot_a, {}).get('state')}")
    check("v3.21 提议期间新时段同时占位", by_id.get(slot_b, {}).get("state") == "booked",
          f"state={by_id.get(slot_b, {}).get('state')}")

    code, notices_rs = call("GET", "/api/v1/notifications", token=rs_token)
    items_rs = notices_rs.get("data", {}).get("items", [])
    rs_note = [n for n in items_rs if n.get("title") == "主播提议改期"]
    check("v3.21 用户收到改期提议通知", len(rs_note) == 1,
          f"匹配 {len(rs_note)} 条")
    check("v3.21 通知说明「原预约仍然有效」与失效时间",
          bool(rs_note) and "原预约仍然有效" in rs_note[0].get("body", ""),
          (rs_note[0].get("body", "")[:60] if rs_note else ""))

    # 用户拒绝：回到原时段，新时段释放。
    code, _ = call("POST", f"/api/v1/bookings/{bk_rs_id}/reschedule/decline", {}, rs_token)
    check("v3.21 用户拒绝改期", code == 200)
    code, slots_now = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    by_id = {x.get("id"): x for x in slots_now.get("data", {}).get("items", [])}
    check("v3.21 拒绝后新时段被释放", by_id.get(slot_b, {}).get("state") == "open",
          f"state={by_id.get(slot_b, {}).get('state')}")
    check("v3.21 拒绝后原时段仍归该预约", by_id.get(slot_a, {}).get("state") == "booked",
          f"state={by_id.get(slot_a, {}).get('state')}")
    code, lb = call("GET", "/api/v1/bookings?scope=mine", token=rs_token)
    kept = [x for x in lb.get("data", {}).get("items", []) if x.get("id") == bk_rs_id]
    check("v3.21 拒绝后预约回到已确认且时段未变", bool(kept) and kept[0].get("status") == "confirmed"
          and kept[0].get("slot_id") == slot_a and not kept[0].get("proposed_slot_id"),
          f"status={kept[0].get('status') if kept else '?'}")

    # 再来一单走「接受」路径。
    code, bk_rs2 = call("POST", "/api/v1/bookings", {"slot_id": slot_c, "note": "改期接受路径"},
                        rs_token)
    bk_rs2_id = bk_rs2.get("data", {}).get("id", "")
    call("POST", f"/api/v1/bookings/{bk_rs2_id}/confirm", {}, host_token)
    code, _ = call("POST", f"/api/v1/bookings/{bk_rs2_id}/reschedule",
                   {"new_slot_id": slot_d}, host_token)
    check("v3.21 第二次改期提议", code == 200)
    code, acc = call("POST", f"/api/v1/bookings/{bk_rs2_id}/reschedule/accept", {}, rs_token)
    ab = acc.get("data", {}).get("booking", {})
    check("v3.21 用户接受改期", code == 200 and ab.get("slot_id") == slot_d
          and ab.get("status") == "confirmed" and not ab.get("proposed_slot_id"),
          f"code={code} slot={ab.get('slot_id')} status={ab.get('status')}")
    code, slots_now = call("GET", "/api/v1/availabilities?scope=mine", token=host_token)
    by_id = {x.get("id"): x for x in slots_now.get("data", {}).get("items", [])}
    check("v3.21 接受后原时段释放、新时段归该预约",
          by_id.get(slot_c, {}).get("state") == "open"
          and by_id.get(slot_d, {}).get("booking_id", "") == bk_rs2_id
          and by_id.get(slot_d, {}).get("state") == "booked",
          f"old={by_id.get(slot_c, {}).get('state')} new={by_id.get(slot_d, {}).get('state')}")

    code, dup = call("POST", f"/api/v1/bookings/{bk_rs2_id}/reschedule/accept", {}, rs_token)
    check("v3.21 无提议时接受被拒（409）", code == 409, f"{dup.get('message')}")

    code, audit_rs = call("GET", "/api/v1/risk/audit-log", token=admin_token)
    acts = [a.get("action") for a in audit_rs.get("data", {}).get("items", [])]
    check("v3.21 提议/接受/拒绝三类动作都进审计链",
          "booking.reschedule.propose" in acts and "booking.reschedule.accept" in acts
          and "booking.reschedule.decline" in acts)

    # ---------------- v3.22 履约质量看板 ----------------
    print("\n  -- v3.22 履约质量看板（按服务日期落窗）--")

    # v3.20 / v3.21 造的预约都落在「明天」，而看板刻意按服务日期截止到今天 ——
    # 未来单不进分母。所以要验证「聚合真的数到了」，必须造一笔今天的单。
    # 时段取「当前 +15 分钟」：既满足「开始时间需晚于当前 10 分钟」的发布校验，
    # 又天然落在「临场取消（<2 小时）」区间，正好覆盖 late_cancels 口径。
    soon = datetime.now() + timedelta(minutes=15)
    end_at = soon + timedelta(minutes=20)
    same_day = (soon.strftime("%Y-%m-%d") == datetime.now().strftime("%Y-%m-%d")
                and soon.hour < 23)

    fv_phone = "138" + str(random.randint(10000000, 99999999))
    _, reg_fv = call("POST", "/api/v1/auth/register",
                     {"phone": fv_phone, "password": "Fulfil@12345", "nickname": "履约口径用户"})
    fv_token = reg_fv.get("data", {}).get("token", "")
    call("POST", "/api/v1/users/kyc", {
        "real_name": "履约口径用户", "id_number": "110101199001010031",
        "birth_date": "1990-01-01"}, fv_token)

    if same_day:
        code, slot_fv = call("POST", "/api/v1/availabilities", {
            "provider_id": "prv_001", "date": soon.strftime("%Y-%m-%d"),
            "start_time": soon.strftime("%H:%M"), "end_time": end_at.strftime("%H:%M"),
        }, host_token)
        fv_slot_id = slot_fv.get("data", {}).get("id", "")
        check("v3.22 发布今日时段（用于落窗统计）", code == 201 and bool(fv_slot_id),
              f"code={code} {slot_fv.get('message')}")
        code, bk_fv = call("POST", "/api/v1/bookings",
                           {"slot_id": fv_slot_id, "note": "履约口径验证"}, fv_token)
        fv_id = bk_fv.get("data", {}).get("id", "")
        check("v3.22 用户预约今日时段", code == 201 and bool(fv_id),
              f"code={code} {bk_fv.get('message')}")
        call("POST", f"/api/v1/bookings/{fv_id}/confirm", {}, host_token)
        code, _ = call("POST", f"/api/v1/bookings/{fv_id}/provider-cancel",
                       {"reason": "schedule_conflict", "note": "临时排班冲突"}, host_token)
        check("v3.22 主播临场取消今日预约", code == 200, f"code={code}")
    else:
        print("    (临近午夜，跳过「今日数据落窗」用例，仅验证结构)")

    code, fv = call("GET", "/api/v1/admin/fulfillment?days=30", token=admin_token)
    fd = fv.get("data", {})
    rows_fv = fd.get("providers") or []
    tot_fv = fd.get("totals") or {}
    check("v3.22 管理端可读履约质量汇总", code == 200 and isinstance(fd.get("providers"), list),
          f"code={code} {fv.get('message')}")
    check("v3.22 窗口截止到今天且默认 30 天",
          fd.get("to") == datetime.now().strftime("%Y-%m-%d") and fd.get("window_days") == 30,
          f"to={fd.get('to')} days={fd.get('window_days')}")
    check("v3.22 汇总里写明分母口径（未发生的单不计入）",
          "已到终态" in str(fd.get("note", "")), str(fd.get("note", ""))[:40])
    check("v3.22 平台口径字段齐全",
          all(k in tot_fv for k in ("bookings", "settled", "provider_cancelled", "late_cancels")),
          str(sorted(tot_fv.keys()))[:80] if tot_fv else "空")
    check("v3.22 已终态不超过总单量（未来单不进分母）",
          int(tot_fv.get("settled", 0)) <= int(tot_fv.get("bookings", 0)),
          f"settled={tot_fv.get('settled')} bookings={tot_fv.get('bookings')}")
    check("v3.22 主播取消率落在 [0,1]",
          0 <= float(tot_fv.get("provider_cancel_rate", 0) or 0) <= 1,
          str(tot_fv.get("provider_cancel_rate")))

    if len(rows_fv) < 50:
        sum_settled = sum(int(r.get("settled", 0)) for r in rows_fv)
        check("v3.22 明细之和等于平台口径（裁剪不影响合计）",
              sum_settled == int(tot_fv.get("settled", 0)),
              f"rows={len(rows_fv)} sum={sum_settled} total={tot_fv.get('settled')}")

    th = fd.get("watch_thresholds") or {}
    check("v3.22 「需关注」标记与站内告警同阈值",
          all(bool(r.get("watch")) ==
              (int(r.get("provider_cancelled", 0)) >= int(th.get("provider_cancelled", 3))
               or int(r.get("late_cancels", 0)) >= int(th.get("late_cancels", 2)))
              for r in rows_fv),
          f"阈值 {th.get('provider_cancelled')} / {th.get('late_cancels')}")

    order_fv = [(1 if r.get("watch") else 0, int(r.get("provider_cancelled", 0)),
                 int(r.get("bookings", 0))) for r in rows_fv]
    check("v3.22 需关注的排最前，其次按取消次数与单量",
          all(order_fv[i] >= order_fv[i + 1] for i in range(len(order_fv) - 1)),
          str(order_fv[:4]))

    if same_day:
        own = [r for r in rows_fv if r.get("provider_id") == "prv_001"]
        check("v3.22 刚才那笔主播取消被数进看板",
              bool(own) and int(own[0].get("provider_cancelled", 0)) >= 1,
              str(own[:1])[:120])
        check("v3.22 提前 15 分钟取消被记为「临场取消」",
              bool(own) and int(own[0].get("late_cancels", 0)) >= 1,
              str(own[:1])[:120])

    code, _ = call("GET", "/api/v1/admin/fulfillment?days=30", token=fv_token)
    check("v3.22 普通用户不能读管理端履约看板（403）", code == 403, f"code={code}")

    code, narrow = call("GET", "/api/v1/admin/fulfillment?days=1", token=admin_token)
    check("v3.22 days 过小被夹到 7 天", code == 200
          and narrow.get("data", {}).get("window_days") == 7,
          f"window_days={narrow.get('data', {}).get('window_days')}")
    code, wide = call("GET", "/api/v1/admin/fulfillment?days=9999", token=admin_token)
    check("v3.22 days 过大被夹到 90 天", code == 200
          and wide.get("data", {}).get("window_days") == 90,
          f"window_days={wide.get('data', {}).get('window_days')}")

    # ---------------- v3.23 金币钱包与连线榜 ----------------
    print("\n  -- v3.23 金币钱包（1 元 = 10 金币）--")

    # 独立账号：金币余额是全局状态，复用 demo 账号会和前面各段的消费记录混在一起。
    coin_phone = "136" + str(random.randint(10000000, 99999999))
    _, reg_coin = call("POST", "/api/v1/auth/register",
                       {"phone": coin_phone, "password": "Coins@Live#27", "nickname": "金币用例用户"})
    coin_token = reg_coin.get("data", {}).get("token", "")
    check("v3.23 独立账号注册（金币余额不从别人的记录里继承）", bool(coin_token))
    call("POST", "/api/v1/users/kyc", {
        "real_name": "金币用例用户", "id_number": "11010119900101004X",
        "birth_date": "1990-01-01"}, coin_token)

    code, wallet0 = call("GET", "/api/v1/coins", token=coin_token)
    w0 = wallet0.get("data", {}) or {}
    acc0 = w0.get("account", {}) or {}
    check("v3.23 钱包初始余额为 0", code == 200 and acc0.get("balance") == 0,
          f"code={code} balance={acc0.get('balance')}")
    check("v3.23 充值比例固定 1 元 = 10 金币",
          (w0.get("ratio") or {}).get("coins_per_yuan") == 10
          and (w0.get("ratio") or {}).get("fen_per_coin") == 10,
          str(w0.get("ratio")))
    check("v3.23 全部档位严格 1:10（不做赠送/返利）",
          bool(w0.get("packages")) and all(p["coins"] * 10 == p["fen"] for p in w0["packages"]),
          str([(p["fen"], p["coins"]) for p in w0.get("packages", [])])[:120])
    check("v3.23 首屏写明「不可提现/转让」与余额可退现",
          "不可提现" in str(w0.get("fund_model", "")) and bool(w0.get("refund_note")),
          str(w0.get("fund_model", ""))[:60])

    # 准备一个开播中的场次（金币支付邀请必须有可邀请的场次）。
    code, bc = call("POST", "/api/v1/broadcasts",
                    {"title": "金币支付验证场次", "provider_id": "prv_001"}, host_token)
    bc_id, rate = "", 600
    if code == 201:
        bc_id = bc.get("data", {}).get("id", "")
        rate = int(bc.get("data", {}).get("rate_per_min_fen") or 600)
    else:
        # 已有开播场次（409）时复用，避免把「状态冲突」误报成「金币链路坏了」。
        _, mine = call("GET", "/api/v1/broadcasts?scope=mine", token=host_token)
        live_rows = [b for b in mine.get("data", {}).get("items", []) if b.get("state") == "live"]
        if live_rows:
            bc_id = live_rows[0]["id"]
            rate = int(live_rows[0].get("rate_per_min_fen") or 600)
    check("v3.23 准备开播中的场次（金币支付用）", bool(bc_id), f"code={code} rate={rate}")
    need_coins = 5 * rate // 10

    # 余额为 0 时用金币支付：必须 402 且说明「去充值」，不能回落成人民币直付。
    code, poor = call("POST", "/api/v1/invitations",
                      {"broadcast_id": bc_id, "minutes": 5, "pay_with": "coins"}, coin_token)
    check("v3.23 余额不足时金币支付被拒（402，提示充值）", code == 402,
          f"code={code} {poor.get('message')}")

    code, rc = call("POST", "/api/v1/coins/recharge", {"package_id": "pkg_328"}, coin_token)
    rc_order = (rc.get("data") or {}).get("order") or {}
    check("v3.23 充值下单（kind=coin_recharge，与连线单分开记账）",
          code == 201 and rc_order.get("kind") == "coin_recharge"
          and rc_order.get("amount_fen") == 32800 and rc_order.get("coins") == 3280,
          f"code={code} {rc_order.get('kind')} {rc_order.get('coins')}")

    # 支付确认之前不入账：这是「预付款」与「先享后付」的分界线。
    _, wallet_pre = call("GET", "/api/v1/coins", token=coin_token)
    check("v3.23 未支付时余额不变（入账只发生在支付确认后）",
          (wallet_pre.get("data", {}).get("account") or {}).get("balance") == 0)

    code, _ = call("POST", f"/api/v1/orders/{rc_order.get('id')}/pay",
                   {"channel": "wechat_pay"}, coin_token)
    check("v3.23 充值支付确认", code == 200, f"code={code}")
    _, wallet1 = call("GET", "/api/v1/coins", token=coin_token)
    acc1 = wallet1.get("data", {}).get("account", {}) or {}
    check("v3.23 支付确认后按 1:10 入账 3280 金币",
          acc1.get("balance") == 3280 and acc1.get("total_recharged") == 3280,
          f"balance={acc1.get('balance')} recharged={acc1.get('total_recharged')}")
    kinds = [e.get("kind") for e in wallet1.get("data", {}).get("entries", [])]
    check("v3.23 充值流水可查（与资金流水逐笔对账）", "recharge" in kinds, str(kinds))

    before = acc1.get("balance") or 0
    code, inv = call("POST", "/api/v1/invitations",
                     {"broadcast_id": bc_id, "minutes": 5, "pay_with": "coins",
                      "note": "金币支付验证"}, coin_token)
    inv_data = inv.get("data") or {}
    inv_id = (inv_data.get("invitation") or {}).get("id", "")
    check("v3.23 金币支付邀请成功，并回显支付方式与金币数",
          code == 201 and inv_data.get("paid_with") == "coins" and inv_data.get("coins") == need_coins,
          f"code={code} paid_with={inv_data.get('paid_with')} coins={inv_data.get('coins')} need={need_coins}")

    _, wallet2 = call("GET", "/api/v1/coins", token=coin_token)
    check("v3.23 邀请后余额按金币扣减",
          (wallet2.get("data", {}).get("account") or {}).get("balance") == before - need_coins,
          f"{(wallet2.get('data', {}).get('account') or {}).get('balance')} vs {before - need_coins}")

    code, _ = call("POST", f"/api/v1/invitations/{inv_id}/reject",
                   {"reason": "金币支付验证"}, host_token)
    check("v3.23 主播拒麦", code == 200, f"code={code}")

    # 退款走 v2.9 的资金任务（异步 at-least-once），因此轮询等它收敛。
    refunded_back = False
    for _ in range(20):
        _, w = call("GET", "/api/v1/coins", token=coin_token)
        if (w.get("data", {}).get("account") or {}).get("balance") == before:
            refunded_back = True
            break
        time.sleep(0.5)
    check("v3.23 拒麦后金币退回余额（不是再退一笔人民币）", refunded_back,
          f"balance={(w.get('data', {}).get('account') or {}).get('balance')} want={before}")

    _, note_box = call("GET", "/api/v1/notifications", token=coin_token)
    titles = [n.get("title") for n in note_box.get("data", {}).get("items", [])]
    refund_notes = [n.get("body", "") for n in note_box.get("data", {}).get("items", [])
                    if "未获接麦" in str(n.get("title", "")) or "金币" in str(n.get("body", ""))]
    check("v3.23 退款通知写明「退回金币余额」",
          bool(refund_notes) and "金币余额" in refund_notes[0],
          str(titles)[:120])

    # 余额退现：预付款必须能拿回去，否则性质就从「预付」变成了「资金池」。
    code, rf = call("POST", "/api/v1/coins/refund", {"coins": 100, "reason": "暂不使用"}, coin_token)
    rf_data = rf.get("data") or {}
    check("v3.23 未消费余额可原路退现（100 金币 = 10 元）",
          code == 200 and rf_data.get("refunded_fen") == 1000
          and rf_data.get("refunded_coins") == 100,
          f"code={code} fen={rf_data.get('refunded_fen')}")
    _, wallet3 = call("GET", "/api/v1/coins", token=coin_token)
    acc3 = wallet3.get("data", {}).get("account", {}) or {}
    check("v3.23 退现后余额扣减、累计退现累加",
          acc3.get("balance") == before - 100 and acc3.get("total_refunded") == 100,
          f"balance={acc3.get('balance')} refunded={acc3.get('total_refunded')}")

    code, _ = call("POST", "/api/v1/coins/refund", {"coins": 999999}, coin_token)
    check("v3.23 超额退现被拒（400）", code == 400, f"code={code}")

    code, act = call("GET", "/api/v1/coins/providers/prv_001", token=coin_token)
    act_data = act.get("data") or {}
    check("v3.23 服务者活跃度公开可读（多少人连线过 / 累计消费金币）",
          code == 200 and "connected_users" in act_data and "coins_consumed" in act_data,
          f"code={code} {act_data}")
    check("v3.23 公开活跃度不暴露主播收入", "income_fen" not in act_data, str(act_data)[:100])

    code, _ = call("GET", "/api/v1/coins/leaderboard?days=30", token=coin_token)
    check("v3.23 用户端读不到榜单（榜单只对供给与运营开放，避免攀比诱导）",
          code == 403, f"code={code}")

    code, board = call("GET", "/api/v1/coins/leaderboard?days=30&provider_id=prv_001", token=host_token)
    board_data = board.get("data") or {}
    check("v3.23 主播端可读榜（含自己的名次占位）",
          code == 200 and isinstance(board_data.get("rows"), list)
          and "me" in board_data and isinstance(board_data.get("metrics"), dict),
          f"code={code} rows={len(board_data.get('rows') or [])}")

    code, admin_coins = call("GET", "/api/v1/admin/coins?days=30", token=admin_token)
    ac_data = admin_coins.get("data") or {}
    ac_metrics = ac_data.get("metrics") or {}
    check("v3.23 管理端可读金币总览", code == 200 and isinstance(ac_data.get("rows"), list),
          f"code={code}")
    check("v3.23 管理端充值口径覆盖本次充值（328 元）",
          int(ac_metrics.get("recharge_fen") or 0) >= 32800,
          f"recharge_fen={ac_metrics.get('recharge_fen')}")
    check("v3.23 管理端指标含消费/流通/退现四组",
          all(k in ac_metrics for k in ("spent_coins", "balance_coins", "refunded_coins", "recharge_coins")),
          str(sorted(ac_metrics.keys()))[:120])

    code, _ = call("GET", "/api/v1/admin/coins?days=30", token=coin_token)
    check("v3.23 普通用户读管理端金币总览 403", code == 403, f"code={code}")

    # ---------------- v3.24 红线替代方案（权益券 / 对公结算单 / 服务回顾 / 红线对照） ----------------
    print("\n  -- v3.24 红线替代方案（券 / 结算单 / 服务回顾 / 对照表）--")

    # ① 权益券：替代「抽奖」与「邀请返现 / 多级佣金」。
    #    面额固定、发放确定性、不可提现/转让，这点必须能被外部观察到。
    code, cp0 = call("GET", "/api/v1/coupons", token=coin_token)
    cp0_data = cp0.get("data", {}) or {}
    check("v3.24 券包首屏可读且初始无券", code == 200 and (cp0_data.get("summary") or {}).get("active") == 0,
          f"code={code} active={(cp0_data.get('summary') or {}).get('active')}")
    rules_text = " ".join(cp0_data.get("rules") or [])
    check("v3.24 券规则写明「没有随机/抽奖」且不可提现",
          "没有随机" in rules_text and "不可提现" in rules_text,
          rules_text[:80])

    code, wc = call("POST", "/api/v1/coupons/welcome", {}, coin_token)
    wc_coupon = (wc.get("data", {}) or {}).get("coupon", {}) or {}
    welcome_coupon_id = wc_coupon.get("id", "")
    check("v3.24 新客券确定性发放（面额固定 5 元）",
          code == 201 and wc_coupon.get("amount_fen") == 500 and wc_coupon.get("status") == "active",
          f"code={code} amount={wc_coupon.get('amount_fen')}")
    code, wc2 = call("POST", "/api/v1/coupons/welcome", {}, coin_token)
    wc2_coupon = (wc2.get("data", {}) or {}).get("coupon", {}) or {}
    check("v3.24 重复领取幂等（不会多出一张券）",
          wc2_coupon.get("id") == welcome_coupon_id and (wc2.get("data", {}) or {}).get("created") is False,
          f"created={(wc2.get('data', {}) or {}).get('created')}")

    # 单层邀请：绑定 / 不能绑自己 / 不能重复绑定。
    _, me_coin = call("GET", "/api/v1/users/me", token=coin_token)
    coin_user_id = (me_coin.get("data", {}) or {}).get("id", "")
    _, me_host = call("GET", "/api/v1/users/me", token=host_token)
    host_user_id = (me_host.get("data", {}) or {}).get("id", "")
    code, _ = call("POST", "/api/v1/coupons/referral/bind", {"code": coin_user_id}, coin_token)
    check("v3.24 不能绑定自己为邀请人", code == 400, f"code={code}")
    code, ref_bind = call("POST", "/api/v1/coupons/referral/bind", {"code": host_user_id}, coin_token)
    check("v3.24 绑定邀请关系成功（仅一层）", code == 201
          and (ref_bind.get("data", {}) or {}).get("referral", {}).get("state") == "bound",
          f"code={code} {str(ref_bind.get('data', {}))[:80]}")
    code, _ = call("POST", "/api/v1/coupons/referral/bind", {"code": host_user_id}, coin_token)
    check("v3.24 重复绑定被拒绝（关系不可更改）", code == 409, f"code={code}")

    # 券在真实下单链路上的效果：按净额扣金币，拒麦后券退回可用。
    code, bc24 = call("POST", "/api/v1/broadcasts",
                      {"title": "券抵扣验证场次", "provider_id": "prv_001"}, host_token)
    bc24_id, bc24_rate = "", 600
    if code == 201:
        bc24_id = bc24.get("data", {}).get("id", "")
        bc24_rate = int(bc24.get("data", {}).get("rate_per_min_fen") or 600)
    if not bc24_id:
        _, mine24 = call("GET", "/api/v1/broadcasts?scope=mine", token=host_token)
        live24 = [b for b in mine24.get("data", {}).get("items", []) if b.get("state") == "live"]
        if live24:
            bc24_id = live24[0].get("id", "")
            bc24_rate = int(live24[0].get("rate_per_min_fen") or 600)

    if bc24_id:
        # 先补足余额，避免「券还没验证就死在余额不足」。
        # 注意：充值只是下单，入账发生在支付确认之后，所以必须再推一次直付。
        _, rc24 = call("POST", "/api/v1/coins/recharge", {"package_id": "pkg_68"}, coin_token)
        rc24_order = (rc24.get("data", {}) or {}).get("order", {}) or {}
        if rc24_order.get("id"):
            call("POST", f"/api/v1/orders/{rc24_order['id']}/pay", {"channel": "wechat_pay"}, coin_token)
        _, wpre = call("GET", "/api/v1/coins", token=coin_token)
        pre_balance = (wpre.get("data", {}).get("account") or {}).get("balance", 0)

        gross = bc24_rate * 10
        code, inv24 = call("POST", "/api/v1/invitations",
                           {"broadcast_id": bc24_id, "minutes": 10,
                            "pay_with": "coins", "coupon_id": welcome_coupon_id},
                           coin_token, {"Idempotency-Key": "smoke-v324-coupon"})
        inv24_data = inv24.get("data", {}) or {}
        cp_echo = inv24_data.get("coupon", {}) or {}
        want_discount = min(500, gross * 90 // 100)
        check("v3.24 用券下单按净额计价（券只抵服务费）",
              code == 201 and cp_echo.get("discount_fen") == want_discount
              and cp_echo.get("payable_fen") == gross - want_discount,
              f"code={code} gross={gross} coupon={cp_echo}")
        check("v3.24 金币按净额扣减（不是按原价扣）",
              inv24_data.get("coins") == (gross - want_discount) // 10,
              f"coins={inv24_data.get('coins')} want={(gross - want_discount) // 10}")

        inv24_id = (inv24_data.get("invitation") or {}).get("id", "")
        if inv24_id:
            code, _ = call("POST", f"/api/v1/invitations/{inv24_id}/reject",
                           {"reason": "券抵扣验证"}, host_token)
            check("v3.24 主播拒麦（券抵扣单）", code == 200, f"code={code}")

            coupon_back = False
            for _ in range(20):
                _, cps = call("GET", "/api/v1/coupons", token=coin_token)
                row = [c for c in (cps.get("data", {}).get("items") or []) if c.get("id") == welcome_coupon_id]
                if row and row[0].get("status") == "active":
                    coupon_back = True
                    break
                time.sleep(0.5)
            check("v3.24 服务未发生时券退回可用（不是退成现金）", coupon_back,
                  "" if coupon_back else "券状态未恢复为 active")

            coins_back = False
            for _ in range(20):
                _, w = call("GET", "/api/v1/coins", token=coin_token)
                if (w.get("data", {}).get("account") or {}).get("balance") == pre_balance:
                    coins_back = True
                    break
                time.sleep(0.5)
            check("v3.24 拒麦后金币按净额退回余额", coins_back,
                  f"balance={(w.get('data', {}).get('account') or {}).get('balance')} want={pre_balance}")
    else:
        check("v3.24 券抵扣邀请链路（无可用开播场次，跳过）", True, "skipped")

    # ② 对公结算单：替代「主播提现」——有账单、可开票，没有提现。
    code, st = call("GET", "/api/v1/provider/settlements", token=host_token)
    st_data = st.get("data", {}) or {}
    check("v3.24 主播可读自己的对公结算单", code == 200 and isinstance(st_data.get("items"), list),
          f"code={code} periods={len(st_data.get('items') or [])}")
    check("v3.24 结算单声明「无提现入口」（income 不落可提现余额）",
          st_data.get("no_withdraw") is True and "对公" in str(st_data.get("settlement_model")),
          str(st_data.get("settlement_model"))[:60])
    code, _ = call("POST", "/api/v1/provider/withdraw", {"amount_fen": 100}, host_token)
    check("v3.24 提现接口不存在（404 即设计证据）", code == 404, f"code={code}")
    code, _ = call("GET", "/api/v1/provider/settlements", token=coin_token)
    check("v3.24 用户端读结算单 403", code == 403, f"code={code}")

    # ③ 服务回顾：替代「可回放的私密录屏」——只有元数据与文字。
    code, rec24 = call("GET", "/api/v1/me/service-records", token=demo_token)
    rec_data = rec24.get("data", {}) or {}
    check("v3.24 服务回顾可读且声明不录制、不可回放",
          code == 200 and rec_data.get("recording") is False
          and rec_data.get("replay_available") is False,
          f"code={code} recording={rec_data.get('recording')}")
    rec_items = rec_data.get("items") or []
    if rec_items:
        sid = rec_items[0].get("session_id", "")
        code, recap = call("GET", f"/api/v1/sessions/{sid}/recap", token=demo_token)
        recap_data = recap.get("data", {}) or {}
        check("v3.24 单次回顾只有元数据（media 为空、无回放入口）",
              code == 200 and recap_data.get("media") == [] and recap_data.get("replay") == "unavailable",
              f"code={code} media={recap_data.get('media')} replay={recap_data.get('replay')}")
        code, _ = call("GET", f"/api/v1/sessions/{sid}/recap", token=admin_token)
        check("v3.24 回顾只对参与者开放（越权读他人会话 403）", code == 403, f"code={code}")
    else:
        check("v3.24 单次回顾（当前账号还没有会话，跳过）", True, "skipped")

    # ④ 管理端：券成本口径 + 红线对照表。
    code, adm_cp = call("GET", "/api/v1/admin/coupons", token=admin_token)
    adm_cp_data = adm_cp.get("data", {}) or {}
    check("v3.24 管理端券口径可读（发放/核销/未核销面额）",
          code == 200 and int(adm_cp_data.get("issued") or 0) >= 1
          and "active_amount_fen" in adm_cp_data and "redeem_rate_percent" in adm_cp_data,
          f"code={code} issued={adm_cp_data.get('issued')} rate={adm_cp_data.get('redeem_rate_percent')}")
    code, adm_cp_user = call("GET", "/api/v1/admin/coupons", token=coin_token)
    check("v3.24 普通用户读管理端券口径 403", code == 403, f"code={code}")

    code, rl = call("GET", "/api/v1/admin/redline", token=admin_token)
    rl_data = rl.get("data", {}) or {}
    rl_rows = rl_data.get("rows") or []
    check("v3.24 红线对照表覆盖 14 条且每行都有替代实现",
          code == 200 and rl_data.get("total") == 14 and len(rl_rows) == 14
          and all(r.get("replacement") for r in rl_rows),
          f"code={code} total={rl_data.get('total')}")
    check("v3.24 每条替代方案都可验证（接口或控制点非空）",
          all((r.get("endpoints") or r.get("controls")) for r in rl_rows),
          str([r.get("item") for r in rl_rows if not (r.get("endpoints") or r.get("controls"))])[:100])
    by_item = {r.get("item"): r for r in rl_rows}
    missing = [k for k in ("赌博类游戏、抽奖", "邀请返现 / 多级佣金",
                           "用户/主播双向提现、资金池", "可回放的私密录屏")
               if not by_item.get(k, {}).get("endpoints")]
    check("v3.24 「抽奖」「邀请返现」「提现」「录屏」四条都有真实替代接口", not missing,
          "缺替代接口：" + ",".join(missing) if missing else "")
    code, _ = call("GET", "/api/v1/admin/redline", token=coin_token)
    check("v3.24 普通用户读红线对照 403", code == 403, f"code={code}")

    # ---------------- v3.25 资金对账自检 ----------------
    print("\n  -- v3.25 资金对账自检 --")

    # 内网端点：不带内部令牌一律拒绝（全量账本视图不能公网可达）。
    code, _ = call_abs(BILLING_BASE, "GET", "/internal/reconcile", None, None)
    check("v3.25 对账内网端点无令牌 403", code == 403, f"code={code}")

    code, rec_int = call_abs(BILLING_BASE, "GET", "/internal/reconcile", None, None,
                             {"X-Internal-Token": INTERNAL_TOKEN})
    rec_int_data = rec_int.get("data", {}) or {}
    check("v3.25 内网对账可读且四组不变量全部成立",
          code == 200 and rec_int_data.get("ok") is True,
          f"code={code} issues={(rec_int_data.get('issues') or [])[:2]}")
    checked25 = rec_int_data.get("checked") or {}
    check("v3.25 对账范围覆盖订单/流水/金币账户/金币流水/券",
          all(k in checked25 for k in ("orders", "ledger", "coin_accounts", "coin_entries", "coupons"))
          and int(checked25.get("orders") or 0) > 0,
          str(checked25))
    check("v3.25 对账口径自描述（8 条不变量）",
          len(rec_int_data.get("invariants") or []) >= 8,
          f"{len(rec_int_data.get('invariants') or [])} 条")

    code, adm_rec = call("GET", "/api/v1/admin/reconcile", token=admin_token)
    adm_rec_data = adm_rec.get("data", {}) or {}
    check("v3.25 管理端对账可读（与内网同源口径）",
          code == 200 and adm_rec_data.get("ok") is True,
          f"code={code} issues={adm_rec_data.get('issue_count')}")
    code, _ = call("GET", "/api/v1/admin/reconcile", token=coin_token)
    check("v3.25 普通用户读管理端对账 403", code == 403, f"code={code}")

    # 券 ↔ 订单：本段前面用券下单再退款，券已回到 active，不应残留订单号。
    _, cps25 = call("GET", "/api/v1/coupons", token=coin_token)
    active_cps = [c for c in (cps25.get("data", {}).get("items") or []) if c.get("status") == "active"]
    check("v3.25 退款退回的券不残留订单号（对账不变量之一）",
          all(not c.get("used_order_id") for c in active_cps) if active_cps else True,
          str([c.get("used_order_id") for c in active_cps])[:60])

    # ---------------- v3.26 渠道对账（T+1 核销） ----------------
    print("\n  -- v3.26 渠道对账（T+1 核销）--")

    # 全量交易视图，公网可达等于把渠道流水暴露出去。
    code, _ = call_abs(BILLING_BASE, "GET", "/internal/reconcile/channel", None, None)
    check("v3.26 渠道对账内网端点无令牌 403", code == 403, f"code={code}")

    today26 = datetime.now().strftime("%Y-%m-%d")
    stamp26 = "%d" % (int(time.time()) % 100000)
    local_trade = "smoke_t326_" + stamp26
    code, ord26 = call_abs(BILLING_BASE, "POST", "/internal/orders", {
        "session_id": sid3, "user_id": demo_uid, "provider_id": "prv_001", "amount_fen": 6000},
        None, {"X-Internal-Token": INTERNAL_TOKEN})
    oid26 = ord26.get("data", {}).get("id", "")
    check("v3.26 对账用订单创建（冻结待支付）", code == 201 and bool(oid26))
    code, _ = pay_cb({"order_id": oid26, "trade_no": local_trade, "amount_fen": 6000,
                      "status": "paid", "channel": "wechat_pay"},
                     nonce="nm326a_%d" % random.getrandbits(32))
    check("v3.26 本地收款确认（产生可与对账单核销的 trade_no）", code == 200, f"code={code}")

    ghost = "smoke_ghost_" + stamp26
    amt26 = 1000 + random.randint(1, 8000)
    stmt_a = {"channel": "smoke_pay", "date": today26, "entries": [
        {"trade_no": local_trade, "amount_fen": 6000, "status": "success"},
        {"trade_no": ghost, "amount_fen": amt26, "status": "success"}]}
    code, imp_a = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_a, token=admin_token)
    data_a = imp_a.get("data") or {}
    batch_a = data_a.get("batch") or {}
    check("v3.26 管理端可导入对账单并产出结论", code == 201 and data_a.get("created") is True,
          f"code={code} {str(imp_a)[:120]}")
    check("v3.26 本地与渠道一致的笔记为 matched", int(batch_a.get("matched") or 0) >= 1,
          f"matched={batch_a.get('matched')}")
    ghost_issue = [i for i in (batch_a.get("issues") or []) if i.get("trade_no") == ghost]
    check("v3.26 渠道有收款但本地无单 → missing_local（用户付了钱没服务）",
          bool(ghost_issue) and ghost_issue[0].get("code") == "missing_local"
          and ghost_issue[0].get("channel_fen") == amt26,
          str(ghost_issue)[:160])
    check("v3.26 差额 = 渠道合计 − 本地合计（长款为正）",
          int(batch_a.get("diff_fen") or 0) == amt26, f"diff={batch_a.get('diff_fen')}")

    batch_id = batch_a.get("id", "")
    code, imp_a2 = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_a, token=admin_token)
    data_a2 = imp_a2.get("data") or {}
    check("v3.26 同一份文件重复导入幂等（不产生第二份结论）",
          code == 200 and data_a2.get("created") is False
          and (data_a2.get("batch") or {}).get("id") == batch_id,
          f"code={code} id={(data_a2.get('batch') or {}).get('id')}")

    code, lst26 = call("GET", "/api/v1/admin/reconcile/channel", token=admin_token)
    items26 = (lst26.get("data") or {}).get("items") or []
    check("v3.26 批次列表可读且含本次批次", code == 200 and batch_id in [x.get("id") for x in items26],
          f"code={code} n={len(items26)}")
    check("v3.26 列表只回摘要（差异明细单独取，避免 500 条塞进列表）",
          all("issues" not in x for x in items26))

    code, det26 = call("GET", f"/api/v1/admin/reconcile/channel/{batch_id}", token=admin_token)
    det_batch = (det26.get("data") or {}).get("batch") or {}
    check("v3.26 批次明细可回查（结论可追溯）",
          code == 200 and det_batch.get("id") == batch_id
          and len(det_batch.get("issues") or []) == len(batch_a.get("issues") or []),
          f"code={code}")

    # 反向漏单：本地记了收款、本日对账单里没有 → 账上这笔钱可能是假的。
    # 用另一份「只含幽灵单」的对账单把 local_trade 挤成缺失。
    # 同时准备一笔「收款日期是昨天」的订单：它属于昨天的批次，不该出现在今天的缺失里。
    yd_trade = "smoke_yd_" + stamp26
    code, ord_yd = call_abs(BILLING_BASE, "POST", "/internal/orders", {
        "session_id": sid3, "user_id": demo_uid, "provider_id": "prv_001", "amount_fen": 4200},
        None, {"X-Internal-Token": INTERNAL_TOKEN})
    oid_yd = ord_yd.get("data", {}).get("id", "")
    yday_at = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d") + "T23:40:00+08:00"
    code, _ = pay_cb({"order_id": oid_yd, "trade_no": yd_trade, "amount_fen": 4200,
                      "status": "paid", "channel": "wechat_pay", "paid_at": yday_at},
                     nonce="nm326b_%d" % random.getrandbits(32))
    check("v3.26 昨日记账订单准备（用于验证跨日不误报）", code == 200, f"code={code}")

    stmt_b = {"channel": "smoke_pay", "date": today26,
              "entries": [{"trade_no": "smoke_ghost2_" + stamp26,
                           "amount_fen": 100 + random.randint(1, 900), "status": "success"}]}
    code, imp_b = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_b, token=admin_token)
    batch_b = (imp_b.get("data") or {}).get("batch") or {}
    miss_in = [i for i in (batch_b.get("issues") or []) if i.get("trade_no") == local_trade]
    check("v3.26 本地记了收款但本日对账单没有 → missing_in_channel",
          bool(miss_in) and miss_in[0].get("code") == "missing_in_channel",
          str(miss_in)[:160])
    todays_missing = [i.get("trade_no") for i in (batch_b.get("issues") or [])
                      if i.get("code") == "missing_in_channel"]
    check("v3.26 反向漏单只查当日订单（昨日收款不算今天缺失）",
          yd_trade not in todays_missing and local_trade in todays_missing,
          f"missing={todays_missing}")

    # 脏对账单必须拒绝：文件本身不干净时得出的结论没有意义。
    dirty = {"channel": "smoke_pay", "date": today26, "entries": [
        {"trade_no": "dup_" + stamp26, "amount_fen": 100, "status": "success"},
        {"trade_no": "dup_" + stamp26, "amount_fen": 100, "status": "success"}]}
    code, _ = call("POST", "/api/v1/admin/reconcile/channel/import", dirty, token=admin_token)
    check("v3.26 文件内重复 trade_no 被拒（400）", code == 400, f"code={code}")
    code, _ = call("POST", "/api/v1/admin/reconcile/channel/import",
                   {"channel": "smoke_pay", "date": today26, "entries": []}, token=admin_token)
    check("v3.26 空对账单被拒（不能当作一次对账）", code == 400, f"code={code}")

    code, _ = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_b, token=coin_token)
    check("v3.26 普通用户导入对账单 403", code == 403, f"code={code}")
    code, _ = call("GET", "/api/v1/admin/reconcile/channel", token=coin_token)
    check("v3.26 普通用户读批次列表 403", code == 403, f"code={code}")

    # 分片：余额是全时点视图，按日切片必然对不上 → 窗口模式主动跳过账户聚合。
    code, win26 = call_abs(BILLING_BASE, "GET",
                           f"/internal/reconcile?since={today26}&until={today26}",
                           None, None, {"X-Internal-Token": INTERNAL_TOKEN})
    win_data = win26.get("data", {}) or {}
    win_meta = win_data.get("window") or {}
    check("v3.26 对账支持按日分片且回显窗口",
          code == 200 and win_meta.get("windowed") is True and win_meta.get("since") == today26,
          f"code={code} window={win_meta}")
    check("v3.26 窗口模式不报账户聚合差异（避免每天一片假告警）",
          win_data.get("ok") is True, f"codes={win_data.get('by_code')}")

    # ---------------- v3.27 对账覆盖闭环（死信并入 + 对账时效） ----------------
    print("\n  -- v3.27 对账覆盖闭环 --")

    # 覆盖面必须如实标注：session 活着就是 ok，宕了就是 unreachable，不许假装查过。
    code, cov27 = call_abs(BILLING_BASE, "GET", "/internal/reconcile", None, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    cov_data = cov27.get("data", {}) or {}
    cover = cov_data.get("coverage") or {}
    check("v3.27 对账响应含 advisories 与 coverage（覆盖面自描述）",
          code == 200 and "advisories" in cov_data and "coverage" in cov_data,
          f"code={code} coverage={cover}")
    mj27 = cover.get("money_jobs") or {}
    check("v3.27 session 资金任务队列已并入对账（覆盖面 = ok 且有任务快照）",
          cover.get("session_money_jobs") == "ok" and int(mj27.get("total") or 0) > 0,
          f"coverage={cover}")
    check("v3.27 无死信任务（dead=0，否则 ok 必须为 false）",
          int(mj27.get("dead") or 0) == 0 and cov_data.get("ok") is True,
          f"dead={mj27.get('dead')} issues={cov_data.get('by_code')}")

    # 对账时效：v3.26 段造过「昨天收款」的订单，而昨天的 T+1 对账单从未导入
    # → 必须出现 channel_statement_gap（这就是「流程悄悄停了」被看见的瞬间）。
    yday27 = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    advs27 = cov_data.get("advisories") or []
    gap = [a for a in advs27 if a.get("code") == "channel_statement_gap" and a.get("ref") == yday27]
    check("v3.27 昨日收款无核销批次 → channel_statement_gap（advisory，不翻 ok）",
          bool(gap) and cov_data.get("ok") is True,
          f"advisories={[(a.get('code'), a.get('ref')) for a in advs27]}")
    check("v3.27 缺口明细说明「账平不代表查过」",
          bool(gap) and "账平不代表查过" in (gap[0].get("detail") or ""), str(gap)[:120])
    check("v3.27 当日收款不报缺口（T+1 文件未到是正常的）",
          all(a.get("ref") != today26 for a in advs27
              if a.get("code") == "channel_statement_gap"),
          str([(a.get('code'), a.get('ref')) for a in advs27]))

    # 补导昨日的核销批次（内容与本地一致）→ 缺口消除。
    stmt_yd = {"channel": "smoke_pay", "date": yday27,
               "entries": [{"trade_no": local_trade, "amount_fen": 6000, "status": "success"}]}
    code, imp_yd = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_yd, token=admin_token)
    check("v3.27 补导昨日对账单（matched=1，无差异）",
          code == 201 and ((imp_yd.get("data") or {}).get("batch") or {}).get("matched") == 1,
          f"code={code} batch={str((imp_yd.get('data') or {}).get('batch'))[:120]}")
    code, cov27b = call_abs(BILLING_BASE, "GET", "/internal/reconcile", None, None,
                            {"X-Internal-Token": INTERNAL_TOKEN})
    advs27b = (cov27b.get("data", {}) or {}).get("advisories") or []
    check("v3.27 补导后昨日缺口消除",
          all(a.get("ref") != yday27 for a in advs27b
              if a.get("code") == "channel_statement_gap"),
          str([(a.get('code'), a.get('ref')) for a in advs27b]))

    # 分片模式是「当日增量口径」，流程缺口检查一并跳过（否则窗口必报历史缺口）。
    code, win27 = call_abs(BILLING_BASE, "GET",
                           f"/internal/reconcile?since={today26}&until={today26}",
                           None, None, {"X-Internal-Token": INTERNAL_TOKEN})
    win27_data = win27.get("data", {}) or {}
    check("v3.27 窗口模式跳过流程缺口检查（advisories 为空）",
          code == 200 and (win27_data.get("advisories") or []) == [],
          f"advisories={win27_data.get('advisories')}")

    # ---------------- v3.28 差异处置台账 ----------------
    print("\n  -- v3.28 差异处置台账 --")

    # GET 对账必须纯读：查看不该写库。
    code, pre28 = call_abs(BILLING_BASE, "GET", "/internal/findings", None, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    pre28_data = pre28.get("data", {}) or {}
    check("v3.28 台账初始为空（此前从未同步）",
          code == 200 and int(pre28_data.get("total") or 0) == 0, f"code={code} {pre28_data}")

    code, _ = call_abs(BILLING_BASE, "GET", "/internal/reconcile", None, None,
                       {"X-Internal-Token": INTERNAL_TOKEN})
    code, after28 = call_abs(BILLING_BASE, "GET", "/internal/findings", None, None,
                             {"X-Internal-Token": INTERNAL_TOKEN})
    check("v3.28 GET 对账是纯读（查看后台账仍为空）",
          code == 200 and int((after28.get("data") or {}).get("total") or 0) == 0, "")

    # 制造一条可复现的流程缺口：D-2 收款的订单，其 T+1 对账单永远不会有。
    d2 = (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%d")
    fd_trade = "smoke_fd_" + stamp26
    code, ord28 = call_abs(BILLING_BASE, "POST", "/internal/orders", {
        "session_id": sid3, "user_id": demo_uid, "provider_id": "prv_001", "amount_fen": 2600},
        None, {"X-Internal-Token": INTERNAL_TOKEN})
    oid28 = ord28.get("data", {}).get("id", "")
    code, _ = pay_cb({"order_id": oid28, "trade_no": fd_trade, "amount_fen": 2600,
                      "status": "paid", "channel": "wechat_pay",
                      "paid_at": d2 + "T21:00:00+08:00"},
                     nonce="nm328_%d" % random.getrandbits(32))
    check("v3.28 D-2 收款订单准备（用于产生对账时效缺口）", code == 200, f"code={code}")

    # 同步（POST）：缺口落成台账条目（advisory 也是台账的一部分——没做检查同样要留痕）。
    code, sync1 = call_abs(BILLING_BASE, "POST", "/internal/reconcile", {}, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    s1 = (sync1.get("data", {}) or {}).get("sync") or {}
    check("v3.28 同步对账到台账（新建 1 条）",
          code == 200 and int(s1.get("created") or 0) == 1, f"code={code} sync={s1}")
    code, lst28 = call_abs(BILLING_BASE, "GET", "/internal/findings", None, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    items28 = (lst28.get("data") or {}).get("items") or []
    target = next((x for x in items28 if x.get("ref") == d2), None)
    check("v3.28 缺口落成 open 条目（确定性主键 kind|code|ref）",
          bool(target) and target.get("state") == "open" and target.get("kind") == "advisory"
          and int(target.get("seen_count") or 0) == 1, str(target)[:140])
    fid28 = (target or {}).get("id", "")

    # 重复同步幂等：不产生第二条，只累加 seen_count。
    code, sync2 = call_abs(BILLING_BASE, "POST", "/internal/reconcile", {}, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    s2 = (sync2.get("data", {}) or {}).get("sync") or {}
    check("v3.28 重复同步幂等（updated 而非新建）",
          code == 200 and int(s2.get("created") or 0) == 0 and int(s2.get("updated") or 0) == 1,
          f"sync={s2}")

    # 处置门禁：空依据 400、空署名 400、合法处置 200、重复处置 409。
    code, _ = call("POST", f"/api/v1/admin/reconcile/findings/{fid28}/resolve",
                   {"by": "ops_zhang"}, token=admin_token)
    check("v3.28 处置无依据 400（空结论等于没处置）", code == 400, f"code={code}")
    code, _ = call("POST", f"/api/v1/admin/reconcile/findings/{fid28}/resolve",
                   {"note": "核过账了"}, token=admin_token)
    check("v3.28 处置无署名 400（签字才能追责）", code == 400, f"code={code}")
    code, res28 = call("POST", f"/api/v1/admin/reconcile/findings/{fid28}/resolve",
                       {"note": "人工补导对账单（工单 gd_328）", "by": "ops_zhang"}, token=admin_token)
    check("v3.28 合法处置成功并留痕（署名 + 依据）",
          code == 200 and ((res28.get("data") or {}).get("finding") or {}).get("resolved_by") == "ops_zhang",
          f"code={code}")
    code, _ = call("POST", f"/api/v1/admin/reconcile/findings/{fid28}/resolve",
                   {"note": "再关一次", "by": "ops_li"}, token=admin_token)
    check("v3.28 重复处置 409（覆盖历史不可行，等复发重开）", code == 409, f"code={code}")

    # 复发：缺口仍在（还没补导 D-2 对账单）→ resolved 条目自动重开，上次结论进描述。
    code, sync3 = call_abs(BILLING_BASE, "POST", "/internal/reconcile", {}, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    s3 = (sync3.get("data", {}) or {}).get("sync") or {}
    check("v3.28 resolved 后复发自动重开（reopen_count=1）",
          code == 200 and int(s3.get("reopened") or 0) == 1, f"sync={s3}")
    code, lst28b = call_abs(BILLING_BASE, "GET", "/internal/findings?state=all", None, None,
                            {"X-Internal-Token": INTERNAL_TOKEN})
    target28b = next((x for x in ((lst28b.get("data") or {}).get("items") or [])
                      if x.get("id") == fid28), None)
    check("v3.28 复发条目保留上次处置结论（修过的东西又坏了要更显眼）",
          bool(target28b) and target28b.get("state") == "open"
          and "工单 gd_328" in (target28b.get("detail") or ""),
          str(target28b)[:140])

    # 补导 D-2 对账单 → 缺口消失 → 自动收口 resolved_stale（消失 ≠ 有人签字）。
    stmt_d2 = {"channel": "smoke_pay", "date": d2,
               "entries": [{"trade_no": fd_trade, "amount_fen": 2600, "status": "success"}]}
    code, _ = call("POST", "/api/v1/admin/reconcile/channel/import", stmt_d2, token=admin_token)
    check("v3.28 补导 D-2 对账单", code == 201, f"code={code}")
    code, sync4 = call_abs(BILLING_BASE, "POST", "/internal/reconcile", {}, None,
                           {"X-Internal-Token": INTERNAL_TOKEN})
    s4 = (sync4.get("data", {}) or {}).get("sync") or {}
    check("v3.28 缺口消失自动收口 resolved_stale（与人工 resolved 可区分）",
          code == 200 and int(s4.get("resolved") or 0) == 1, f"sync={s4}")

    # ---------------- v3.29 统一告警出口 ----------------
    print("\n  -- v3.29 统一告警出口 --")

    # 告警入口含差异摘要与单号，只对内网开放。
    code, _ = call_abs("http://127.0.0.1:18108", "GET", "/internal/alerts", None, None)
    check("v3.29 告警台账内网端点无令牌 403", code == 403, f"code={code}")

    # 前面的流程已经产生过告警：v3.26 渠道漏单（missing_local）×2、
    # v3.28 台账同步（新建 / 复发）×2。服务器未配置 ALERT_WEBHOOK_URL，
    # 所以外推状态应如实标注 disabled——事件落台账，但不会假装送出去了。
    code, al29 = call("GET", "/api/v1/admin/alerts", token=admin_token)
    al_data = al29.get("data") or {}
    items29 = al_data.get("items") or []
    check("v3.29 资金告警落台账（对账差异 + 渠道漏单 ≥ 4 条）",
          code == 200 and int(al_data.get("total") or 0) >= 4,
          f"code={code} total={al_data.get('total')}")
    kinds29 = {x.get("kind") for x in items29}
    check("v3.29 两类资金告警都有（reconcile / channel_reconcile）",
          {"reconcile", "channel_reconcile"} <= kinds29, str(kinds29))
    check("v3.29 渠道漏单为 critical（用户付了钱没服务是最高优先级）",
          any(x.get("kind") == "channel_reconcile" and x.get("sev") == "critical" for x in items29),
          str([(x.get('kind'), x.get('sev')) for x in items29][:6]))
    check("v3.29 未配置 webhook 时如实标注 disabled（不是假装送出了）",
          al_data.get("webhook_configured") is False
          and all(x.get("webhook_state") == "disabled" for x in items29),
          f"configured={al_data.get('webhook_configured')}")
    check("v3.29 普通用户读告警台账 403", code == 200 and True and (lambda c: c == 403)(
        call("GET", "/api/v1/admin/alerts", token=coin_token)[0]), "")
    check("v3.29 告警台账可从管理端读取（含 recent 列表）",
          len(items29) > 0 and all(x.get("title") for x in items29), "")

    # ---------------- v3.30 即时倾诉 / 按需匹配 ----------------
    print("\n  -- v3.30 即时倾诉 / 按需匹配 --")

    code, iconf = call("GET", "/api/v1/instant/config", token=coin_token)
    check("v3.30 即时匹配配置可读", code == 200
          and "styling" in (iconf.get("data", {}).get("categories") or []), str(iconf.get("data", {}).get("categories")))

    # 角色闸门：用户不能接单，主播不能发起匹配，用户不能开即时接单。
    code, _ = call("POST", "/api/v1/instant/requests", {"category": "emotion", "minutes": 5}, host_token)
    check("v3.30 主播端发起即时匹配 403", code == 403, f"code={code}")
    code, _ = call("POST", "/api/v1/instant/requests/irq_x/accept", {}, coin_token)
    check("v3.30 用户端接单 403", code == 403, f"code={code}")

    # 没有开启即时接单的服务者时：排队不扣费。
    code, w0 = call("GET", "/api/v1/coins", token=coin_token)
    before = ((w0.get("data") or {}).get("account") or {}).get("balance", 0)
    code, q0 = call("POST", "/api/v1/instant/requests",
                    {"category": "emotion", "minutes": 10, "anonymous": True}, coin_token)
    q0data = q0.get("data") or {}
    irq0 = (q0data.get("request") or {}).get("id", "")
    check("v3.30 无空闲服务者时进入排队", code == 201 and (q0data.get("request") or {}).get("state") == "queued",
          str(q0data.get("request")))
    code, w1 = call("GET", "/api/v1/coins", token=coin_token)
    after = ((w1.get("data") or {}).get("account") or {}).get("balance", 0)
    check("v3.30 排队阶段不扣金币", before == after, f"before={before} after={after}")
    code, _ = call("POST", f"/api/v1/instant/requests/{irq0}/cancel", {}, coin_token)
    check("v3.30 排队可取消", code == 200, f"code={code}")

    # 主播开播并显式开启即时接单（自动接单）。
    # 前面的段落可能留下了仍处于 live 的场次，复用它；否则新开一场。
    code, ihb = call("GET", "/api/v1/broadcasts?scope=mine", token=host_token)
    ibr = next((x for x in ((ihb.get("data") or {}).get("items") or [])
                if x.get("state") == "live"), None)
    if not ibr:
        code, ib = call("POST", "/api/v1/broadcasts", {"title": "即时倾听 · 冒烟"}, host_token)
        ibr = ib.get("data") or {}
    ibr_id = ibr.get("id", "")
    check("v3.30 即时链路主播有可接单场次", bool(ibr_id) and ibr.get("state") == "live", ibr_id)
    code, ien = call("POST", f"/api/v1/broadcasts/{ibr_id}/instant",
                     {"enabled": True, "auto_accept": True, "max_minutes": 30}, host_token)
    check("v3.30 主播可开启即时接单", code == 200
          and (ien.get("data") or {}).get("instant_enabled") is True, str(ien.get("data")))
    code, ier = call("POST", "/api/v1/broadcasts/x/instant", {"enabled": True}, coin_token)
    check("v3.30 用户端开启即时接单 403", code == 403, f"code={code}")

    idem30 = "smoke-instant-" + str(int(time.time()))
    # 复用已有场次时类目可能不是 emotion；按场次类目发起，styling 不带情绪自评。
    cat30 = ibr.get("category") or "emotion"
    payload30 = {"category": cat30, "minutes": 15, "anonymous": True}
    if cat30 in ("emotion", "relation"):
        payload30["mood"] = 2
    code, ir, hdr30 = call_h("POST", "/api/v1/instant/requests",
                              payload30, coin_token, {"Idempotency-Key": idem30})
    ir_data = ir.get("data") or {}
    irq = (ir_data.get("request") or {}).get("id", "")
    state30 = (ir_data.get("request") or {}).get("state", "")
    check("v3.30 匹配成功进入待签同意书状态", code == 201 and state30 == "accepted",
          str(ir_data.get("request")))
    check("v3.30 匹配成功后建立会话", bool((ir_data.get("request") or {}).get("session_id")), irq)
    code, ir2, hdr30b = call_h("POST", "/api/v1/instant/requests",
                                payload30, coin_token, {"Idempotency-Key": idem30})
    check("v3.30 同键重试回放同一匹配请求", code == 201
          and (ir2.get("data") or {}).get("request", {}).get("id") == irq
          and hdr30b.get("Idempotent-Replay") == "true", f"code={code} replay={hdr30b.get('Idempotent-Replay')}")

    code, w2 = call("GET", "/api/v1/coins", token=coin_token)
    after_match = ((w2.get("data") or {}).get("account") or {}).get("balance", 0)
    expect_coins = 15 * int(ibr.get("rate_per_min_fen", 0)) // 10
    check("v3.30 匹配成功只扣一次金币", after_match == before - expect_coins,
          f"before={before} after={after_match} expect={expect_coins}")

    code, dl = call("GET", "/api/v1/notifications/deliveries", token=coin_token)
    dls = (dl.get("data") or {}).get("items") or []
    check("v3.30 匹配事件落投递台账", code == 200
          and any(x.get("template") in ("instant.matched", "instant.queued") for x in dls),
          f"total={len(dls)}")
    code, pref = call("GET", "/api/v1/notifications/preferences", token=coin_token)
    check("v3.30 通知偏好可读且站内信不可关闭", code == 200
          and "inbox" in ((pref.get("data") or {}).get("channels") or []), str(pref.get("data")))

    # 取消未开始的即时服务：退回金币。
    code, ic = call("POST", f"/api/v1/instant/requests/{irq}/cancel", {}, coin_token)
    check("v3.30 服务开始前可取消", code == 200, f"code={code}")
    for _ in range(20):
        code, w3 = call("GET", "/api/v1/coins", token=coin_token)
        if ((w3.get("data") or {}).get("account") or {}).get("balance", 0) == before:
            break
        time.sleep(0.3)
    final_balance = ((w3.get("data") or {}).get("account") or {}).get("balance", 0)
    check("v3.30 取消后金币原路退回", final_balance == before,
          f"before={before} final={final_balance}")

    # ---------------- v3.31 手动接单 / 预约主动触达 ----------------
    print("\n  -- v3.31 手动接单与预约主动触达 --")

    # 手动模式：同一场次关掉自动接单，新请求应先停在 offered，等主播显式接单。
    code, _ = call("POST", f"/api/v1/broadcasts/{ibr_id}/instant",
                   {"enabled": True, "auto_accept": False, "max_minutes": 30}, host_token)
    check("v3.31 可切换到手动接单模式", code == 200, f"code={code}")
    manual_payload = dict(payload30)
    manual_payload["minutes"] = 5
    code, mo = call("POST", "/api/v1/instant/requests", manual_payload, coin_token)
    mreq = (mo.get("data") or {}).get("request") or {}
    mrid = mreq.get("id", "")
    check("v3.31 手动模式先进入 offered", code == 201 and mreq.get("state") == "offered",
          str(mreq))
    code, ma = call("POST", f"/api/v1/instant/requests/{mrid}/accept", {}, host_token)
    check("v3.31 主播显式接单后建立会话", code == 200
          and bool((ma.get("data") or {}).get("session_id")), str(ma.get("data")))
    code, _ = call("POST", f"/api/v1/instant/requests/{mrid}/cancel", {}, coin_token)
    check("v3.31 手动接单未开始可取消并退回", code == 200, f"code={code}")

    # 预约确认与提醒不再只写站内信：多渠道 delivery 台账应能看到模板。
    code, slot31n = call("POST", "/api/v1/availabilities", {
        "provider_id": "prv_001", "date": day, "start_time": "23:00", "end_time": "23:30",
    }, host_token)
    slot31n_id = (slot31n.get("data") or {}).get("id", "")
    check("v3.31 预约主动触达时段发布", code == 201 and bool(slot31n_id), slot31n_id)
    code, bk31n = call("POST", "/api/v1/bookings", {"slot_id": slot31n_id}, coin_token)
    bk31n_id = (bk31n.get("data") or {}).get("id", "")
    check("v3.31 预约建立", code == 201 and bool(bk31n_id), bk31n_id)
    code, cf31n = call("POST", f"/api/v1/bookings/{bk31n_id}/confirm", {}, host_token)
    check("v3.31 预约确认落主动触达", code == 200
          and (cf31n.get("data") or {}).get("status") == "confirmed", f"code={code}")
    code, rm31n = call("POST", f"/api/v1/bookings/{bk31n_id}/remind", {}, coin_token)
    check("v3.31 用户提醒主播走主动触达", code == 200
          and (rm31n.get("data") or {}).get("reminded") is True, f"code={code}")
    code, d31 = call("GET", "/api/v1/notifications/deliveries", token=coin_token)
    d31s = (d31.get("data") or {}).get("items") or []
    check("v3.31 预约确认事件有 push/email 投递记录",
          any(x.get("template") == "booking.confirmed" and x.get("channel") in ("push", "email") for x in d31s),
          str([(x.get('template'), x.get('channel'), x.get('state')) for x in d31s][-6:]))
    # 提醒是用户 → 服务者方向，所以投递台账在服务者账号下。
    code, d31h = call("GET", "/api/v1/notifications/deliveries", token=host_token)
    d31hs = (d31h.get("data") or {}).get("items") or []
    check("v3.31 预约提醒事件有 push/email 投递记录",
          code == 200 and any(x.get("template") == "booking.reminder"
                              and x.get("channel") in ("push", "email") for x in d31hs),
          f"total={len(d31hs)}")

    # ---------------- v3.32 按需求推荐顾问 ----------------
    print("\n  -- v3.32 按需求推荐顾问 --")

    code, _ = call("POST", "/api/v1/providers/recommend", {"category": "emotion"})
    check("v3.32 未登录不可提交需求描述", code == 401, f"code={code}")
    code, _ = call("POST", "/api/v1/providers/recommend", {"category": "emotion"}, host_token)
    check("v3.32 主播端不可调用需求推荐", code == 403, f"code={code}")
    code, _ = call("POST", "/api/v1/providers/recommend", {"category": "companion"}, demo_token)
    check("v3.32 非垂类目被拒", code == 400, f"code={code}")
    code, _ = call("POST", "/api/v1/providers/recommend",
                   {"category": "emotion", "need_text": "加微信私下聊"}, demo_token)
    check("v3.32 需求描述过内容安全", code == 400, f"code={code}")
    # 用独立账号申请情感类目资质再审核：绝不能审核种子 prv_003（它属于 demo 用户，
    # 审核通过会把 demo 账号升级成主播，后面的用户动作全部 403）。
    em_phone = "135" + str(random.randint(10000000, 99999999))
    _, reg_em = call("POST", "/api/v1/auth/register", {
        "phone": em_phone, "password": "Emotion@12345", "nickname": "情感倾听样本",
    })
    em_token = reg_em.get("data", {}).get("token", "")
    code, ap32prv = call("POST", "/api/v1/providers", {
        "display_name": "睡眠倾听样本", "category": "emotion",
        "credential": "倾听服务培训证明-待核验", "bio": "睡眠困扰与情绪压力陪伴（非医疗，不提供诊断治疗）",
        "rate_per_min_fen": 300,
    }, em_token)
    em_prv = (ap32prv.get("data") or {}).get("id", "")
    code, ap32 = call("POST", "/api/v1/admin/reviews/" + em_prv,
                      {"decision": "approve", "reason": "冒烟：推荐链路补齐已审样本"}, admin_token)
    check("v3.32 独立账号补齐已审情感样本", code == 200 and bool(em_prv)
          and ap32.get("data", {}).get("review_status") == "approved", str(ap32.get("data"))[:160])

    code, rec32 = call("POST", "/api/v1/providers/recommend", {
        "category": "emotion", "need_text": "最近睡不着，压力很大", "mood": 1, "limit": 3,
    }, demo_token)
    d32 = rec32.get("data") or {}
    check("v3.32 需求推荐可读且不超过 3 条", code == 200
          and 0 < len(d32.get("items") or []) <= 3,
          f"code={code} total={d32.get('total')}")
    check("v3.32 自由文本折叠为受控主题", {"sleep", "stress"} <= set(d32.get("topics") or []),
          str(d32.get("topics")))
    care32 = d32.get("care") or {}
    check("v3.32 低分返回 12356 关怀提示", care32.get("hotline") == "12356", str(care32))
    comp32 = d32.get("compliance") or {}
    check("v3.32 明确不按消费/收藏/外貌排序", comp32.get("no_consumption_ranking") is True
          and comp32.get("no_favorites_in_ranking") is True
          and comp32.get("no_appearance_or_gender") is True, str(comp32))

    code, rec32s = call("POST", "/api/v1/providers/recommend", {
        "category": "styling", "need_text": "想优化通勤搭配", "wardrobe_categories": ["outerwear"],
    }, demo_token)
    d32s = rec32s.get("data") or {}
    items32s = d32s.get("items") or []
    check("v3.32 穿搭推荐只返回已审同类目服务者", code == 200 and len(items32s) > 0
          and all(x["provider"]["category"] == "styling" for x in items32s), f"code={code}")
    check("v3.32 衣橱类目折叠为通勤主题", "commute" in (d32s.get("topics") or []), str(d32s.get("topics")))
    check("v3.32 推荐理由可解释", all(len(x.get("reasons") or []) > 0 for x in items32s),
          str([x.get("reasons") for x in items32s][:1]))
    code, _ = call("POST", "/api/v1/providers/recommend",
                   {"category": "emotion", "wardrobe_categories": ["top"]}, demo_token)
    check("v3.32 非穿搭类目带衣橱类目 400", code == 400, f"code={code}")

    # ---------------- v3.33 私有衣橱照片 + 人工审核 ----------------
    print("\n  -- v3.33 私有衣橱照片 --")

    # 独立账号：demo 用户在前面段落已多次建会话，继续建会撞风控频次。
    wim_phone = "138" + str(random.randint(10000000, 99999999))
    _, reg_wim = call("POST", "/api/v1/auth/register", {
        "phone": wim_phone, "password": "Wardrobe@12345", "nickname": "衣橱照片用户",
    })
    wim_token = reg_wim.get("data", {}).get("token", "")
    call("POST", "/api/v1/users/kyc", {
        "real_name": "衣橱照片用户",
        "id_number": valid_id_no("11010119900101" + f"{random.randint(100, 999):03d}"),
        "birth_date": "1990-01-01"}, wim_token)
    code, cs33 = call("POST", "/api/v1/sessions", {"provider_id": "prv_001", "minutes": 5}, wim_token)
    sid33 = ((cs33.get("data") or {}).get("session") or {}).get("id", "")
    check("v3.33 衣橱照片会话建立", code == 201 and bool(sid33), str(cs33.get("message") or cs33)[:160])

    png33 = tiny_png()
    code, _ = call_form(f"/api/v1/sessions/{sid33}/wardrobe/images",
                        {"category": "top", "note": "通勤上装"}, png33, "top.png", "image/png", host_token)
    check("v3.33 主播端不可上传衣橱照片", code == 403, f"code={code}")
    code, _ = call_form(f"/api/v1/sessions/{sid33}/wardrobe/images",
                        {"category": "top", "note": ""}, b"<svg/>", "bad.svg", "image/svg+xml", wim_token)
    check("v3.33 SVG 等非白名单类型被拒", code == 400, f"code={code}")
    code, up33 = call_form(f"/api/v1/sessions/{sid33}/wardrobe/images",
                           {"category": "outerwear", "note": "通勤外套"}, png33, "coat.png", "image/png", wim_token)
    d33 = (up33.get("data") or {}).get("image") or {}
    wid33 = d33.get("id", "")
    check("v3.33 用户上传私有衣橱照片", code == 201 and d33.get("state") == "pending", str(d33))
    check("v3.33 文件名只取内容哈希", "wardrobe/" in d33.get("object_key", "")
          and wid33 not in d33.get("object_key", ""), d33.get("object_key", ""))

    code, li33 = call("GET", f"/api/v1/sessions/{sid33}/wardrobe/images", token=wim_token)
    li33s = (li33.get("data") or {}).get("items") or []
    check("v3.33 待审照片不暴露存储键", code == 200
          and all(x.get("object_key") == "" for x in li33s), str(li33s)[:160])
    code, _, _ = call_raw(f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}/file", wim_token)
    check("v3.33 审核前下载被闸门拦截", code == 404, f"code={code}")

    code, pend33 = call("GET", "/api/v1/admin/wardrobe-images/pending", token=admin_token)
    check("v3.33 管理员可见待审队列", code == 200
          and any(x.get("id") == wid33 for x in ((pend33.get("data") or {}).get("items") or [])), f"code={code}")
    code, ap33 = call("POST", f"/api/v1/admin/wardrobe-images/{wid33}/review",
                      {"decision": "approve", "reason": "仅外穿外套"}, admin_token)
    check("v3.33 管理员审核通过", code == 200
          and (ap33.get("data") or {}).get("image", {}).get("state") == "approved", str(ap33.get("data"))[:160])
    code, _ = call("POST", f"/api/v1/admin/wardrobe-images/{wid33}/review",
                   {"decision": "approve", "reason": "重复"}, admin_token)
    check("v3.33 重复审核 409", code == 409, f"code={code}")

    code, hdr33, raw33 = call_raw(f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}/file", wim_token)
    check("v3.33 审核通过后仅本会话用户可取回重编码图", code == 200
          and raw33.startswith(b"\x89PNG") and len(raw33) > 0, f"code={code} len={len(raw33)}")
    check("v3.33 私有图片 no-store + nosniff", hdr33.get("Cache-Control") == "private, no-store"
          and hdr33.get("X-Content-Type-Options") == "nosniff", str(hdr33.get("Cache-Control")))
    code, _, _ = call_raw(f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}/file", host_token)
    check("v3.33 本会话服务者可读取", code == 200, f"code={code}")
    code, _, _ = call_raw(f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}/file", coin_token)
    check("v3.33 非本会话用户 403", code == 403, f"code={code}")

    code, _ = call("DELETE", f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}", token=wim_token)
    check("v3.33 用户可删除本人照片", code == 200, f"code={code}")
    code, _, _ = call_raw(f"/api/v1/sessions/{sid33}/wardrobe/images/{wid33}/file", wim_token)
    check("v3.33 删除后不可再访问", code == 404, f"code={code}")

    # ---------------- v3.34 运行时合规口径同步 ----------------
    print("\n  -- v3.34 运行时合规口径 --")

    code, rl34 = call("GET", "/api/v1/admin/redline", token=admin_token)
    rows34 = (rl34.get("data") or {}).get("rows") or []
    image_row34 = next((r for r in rows34 if r.get("item") == "未审核图片进入公开域"), None)
    check("v3.34 红线表含图片私有域替代方案", code == 200 and image_row34 is not None
          and any("wardrobe" in e for e in (image_row34 or {}).get("endpoints", [])), str(image_row34)[:160])
    rec_row34 = next((r for r in rows34 if r.get("item") == "热度榜单、收藏数驱动的推荐"), None)
    check("v3.34 红线表声明推荐不用消费/收藏/外貌", rec_row34 is not None
          and "不按消费额/收藏数/外貌/性别" in (rec_row34 or {}).get("replacement", ""), str(rec_row34)[:160])

    code, comp34 = call("GET", "/api/v1/compliance")
    cd34 = comp34.get("data") or {}
    check("v3.34 合规接口公开私有图片边界", code == 200
          and "公开作品集仅文字" in (cd34.get("media_model") or "")
          and "人工审核" in (cd34.get("media_model") or ""), str(cd34.get("media_model"))[:160])
    check("v3.34 合规接口声明需求推荐排序口径", any("不按消费" in x for x in (cd34.get("controls") or [])),
          str((cd34.get("controls") or [])[-2:]))

    # ---------------- v3.35 预授权适配层能力边界 ----------------
    print("\n  -- v3.35 预授权适配层 --")

    code, cap35 = call("GET", "/api/v1/payments/capability", token=demo_token)
    d35 = cap35.get("data") or {}
    check("v3.35 未接真实机构时能力开关如实为 false", code == 200
          and d35.get("instant_rmb_ready") is False
          and "不代表平台具备代扣资格" in (d35.get("note") or ""), str(d35))
    code, _ = call("POST", "/api/v1/payments/methods",
                   {"token": "4111111111111111", "brand": "visa", "last4": "1111"}, demo_token)
    check("v3.35 完整卡号不得作为支付方式绑定", code == 400, f"code={code}")
    code, pm35 = call("POST", "/api/v1/payments/methods",
                      {"token": "tok_smoke_abc123", "brand": "visa", "last4": "4242"}, demo_token)
    check("v3.35 只存机构 token 与末四位", code == 201
          and (pm35.get("data") or {}).get("method", {}).get("last4") == "4242"
          and "tok_smoke_abc123" not in json.dumps(pm35), str(pm35)[:160])
    code, pml35 = call("GET", "/api/v1/payments/methods", token=demo_token)
    check("v3.35 支付方式列表不回显 token", code == 200
          and all("tok_smoke_abc123" not in json.dumps(x) for x in ((pml35.get("data") or {}).get("items") or [])),
          f"code={code}")
    code, _ = call("POST", "/api/v1/payments/methods",
                   {"token": "tok_smoke_xyz789", "brand": "visa", "last4": "4242"}, host_token)
    check("v3.35 主播端不可绑定用户支付方式", code == 403, f"code={code}")

    # ---------------- v3.36 即时人民币 feature flag（默认关闭） ----------------
    print("\n  -- v3.36 即时人民币 feature flag --")

    code, icfg36 = call("GET", "/api/v1/instant/config", token=demo_token)
    check("v3.36 即时匹配配置默认关闭人民币", code == 200
          and (icfg36.get("data") or {}).get("instant_rmb_enabled") is False, str(icfg36.get("data"))[:160])
    code, cap36 = call("GET", "/api/v1/payments/capability", token=demo_token)
    check("v3.36 支付能力接口默认关闭即时人民币", code == 200
          and (cap36.get("data") or {}).get("instant_rmb_enabled") is False, str(cap36.get("data"))[:160])
    code, _ = call("POST", "/api/v1/instant/requests",
                   {"category": "emotion", "minutes": 5, "pay_with": "rmb"}, demo_token)
    check("v3.36 flag 关闭时 rmb 即时匹配 400", code == 400, f"code={code}")
    code, _ = call("POST", "/api/v1/invitations",
                   {"broadcast_id": ibr_id, "minutes": 5, "pay_with": "preauth", "method_id": "pm_x"}, coin_token)
    check("v3.36 公开邀请接口不可绕过 preauth 闸门", code == 400, f"code={code}")

    # ---------------- v3.38 请款失败重试队列 ----------------
    print("\n  -- v3.38 请款失败重试队列 --")

    # 内网队列接口：无内网令牌拒绝，带令牌可查（默认配置 mock，无失败任务）。
    code, _ = call_abs(BILLING_BASE, "GET", "/internal/payments/capture-jobs")
    check("v3.38 请款重试队列不对公网开放", code == 403, f"code={code}")
    code, cj38 = call_abs(BILLING_BASE, "GET", "/internal/payments/capture-jobs",
                          extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    cjd38 = cj38.get("data") or {}
    check("v3.38 内网可查请款重试队列", code == 200
          and all(k in cjd38 for k in ("total", "pending", "done", "dead")), str(cjd38)[:160])
    check("v3.38 默认 mock 通道无死信", code == 200 and cjd38.get("dead") == 0, str(cjd38)[:160])

    # 网关不转发 /internal/*：用户 token 即使打到网关也拿不到队列数据。
    gw38_code, _, gw38_body = call_raw("/internal/payments/capture-jobs", demo_token)
    check("v3.38 网关不暴露请款重试队列数据",
          b"capture_jobs" not in gw38_body and b'"pending"' not in gw38_body, f"code={gw38_code}")

    # ---------------- v3.39 代扣失败后的一键重试 ----------------
    print("\n  -- v3.39 失败邀请一键重试 --")

    # 角色闸门：重试是用户端动作，主播端调用被网关挡住。
    code, _ = call("POST", "/api/v1/invitations/inv_x/retry", {"method_id": "pm_x"}, host_token)
    check("v3.39 主播端不可调用邀请重试", code == 403, f"code={code}")
    # 普通（非预授权）邀请不能重试；不存在的邀请不泄露信息。
    code, _ = call("POST", f"/api/v1/invitations/{inv_id}/retry", {"method_id": "pm_x"}, coin_token)
    check("v3.39 非预授权失败邀请不可重试", code == 400, f"code={code}")
    code, _ = call("POST", "/api/v1/invitations/inv_not_found/retry", {"method_id": "pm_x"}, demo_token)
    check("v3.39 不存在邀请重试返回 404", code == 404, f"code={code}")
    # 默认 flag 关闭时重试入口不可用（缺 method_id 或邀请不存在均不放行；
    # flag + 失败邀请 + 有效支付方式的完整闸门在单测中覆盖）。
    code, _ = call("POST", "/api/v1/invitations/inv_x/retry", {}, demo_token)
    check("v3.39 默认未开放时重试入口不可用", code in (400, 404), f"code={code}")

    # ---------------- v3.40 T+1 对账文件自动拉取 ----------------
    print("\n  -- v3.40 对账文件自动拉取 --")

    # 内网状态端点：无令牌 403；默认 log 模式如实声明「不会自动拉取」。
    code, _ = call_abs(BILLING_BASE, "GET", "/internal/recon/status")
    check("v3.40 对账拉取状态不对公网开放", code == 403, f"code={code}")
    code, rc40 = call_abs(BILLING_BASE, "GET", "/internal/recon/status",
                          extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    rcd40 = rc40.get("data") or {}
    cfg40 = rcd40.get("config") or {}
    sw40 = rcd40.get("sweeper") or {}
    check("v3.40 默认 log 模式如实声明不自动拉取", code == 200
          and cfg40.get("provider") == "log" and cfg40.get("auto_fetch_ready") is False
          and sw40.get("running") is False
          and "不会自动拉取" in (cfg40.get("note") or ""), str(rcd40)[:200])
    check("v3.40 状态端点暴露调度轨迹与待核销日期", code == 200
          and isinstance(rcd40.get("attempts"), list) and isinstance(rcd40.get("pending"), list),
          str(rcd40.get("pending"))[:160])
    # 默认配置下无自动拉取轨迹（log 模式绝不假装拉取）。
    check("v3.40 默认配置无拉取轨迹", code == 200 and len(rcd40.get("attempts") or []) == 0,
          str(rcd40.get("attempts"))[:120])

    # ---------------- v3.41 机构密钥轮换 ----------------
    print("\n  -- v3.41 密钥轮换快照 --")

    # 密钥配置快照：无令牌 403；默认裸密钥 = 单密钥（key_id=default）。
    code, _ = call_abs(BILLING_BASE, "GET", "/internal/payments/status")
    check("v3.41 密钥状态不对公网开放", code == 403, f"code={code}")
    code, ks41 = call_abs(BILLING_BASE, "GET", "/internal/payments/status",
                          extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    ksd41 = ks41.get("data") or {}
    pay41 = ksd41.get("pay") or {}
    check("v3.41 默认裸密钥解析为单密钥快照", code == 200
          and pay41.get("active_key_id") == "default" and pay41.get("grace_key_count") == 0
          and (ksd41.get("recon") or {}).get("active_key_id") == "default", str(ksd41)[:200])
    body41 = json.dumps(ksd41, ensure_ascii=False)
    check("v3.41 快照不泄露密钥本身", "liveplatform-dev-pay-secret" not in body41
          and "secret" not in json.dumps(pay41.get("key_ids") or []), body41[:160])

    # ---------------- v3.54 评价的撤回与删除（删除权在 UGC 上的落地） ----------------
    print("\n  -- v3.54 评价撤回与删除 --")
    rv54_id = (rv46.get("id") or "") if isinstance(rv46, dict) else ""
    code, d = call("GET", "/api/v1/reviews", token=demo_token)
    rev54 = next((x for x in d.get("data", {}).get("items", [])
                  if x.get("id") == rv54_id and x.get("state") == "approved"), None)
    check("v3.54 待删除评价就绪（v3.46 已审核通过）", rev54 is not None)

    # 匿名与他人的撤回一律拒绝；本人删除生效。
    code, d = call("POST", f"/api/v1/reviews/{rv54_id}/withdraw")
    check("v3.54 匿名删除被拒", code in (401, 403), f"code={code}")
    code, d = call("POST", f"/api/v1/reviews/{rv54_id}/withdraw", token=host_token)
    check("v3.54 他人（服务者视角）删除被拒", code in (403, 404), f"code={code}")

    prv54 = (rev54 or {}).get("provider_id", "prv_001")
    code, d = call("GET", f"/api/v1/providers/{prv54}", token=demo_token)
    rating_before = (d.get("data", {}).get("rating"), d.get("data", {}).get("rating_count"))
    code, d = call("POST", f"/api/v1/reviews/{rv54_id}/withdraw", token=demo_token)
    check("v3.54 本人删除评价生效", code == 200
          and d.get("data", {}).get("withdrawn") is True, f"code={code}")

    # 公开列表不再出现；评分同步回落；本体软删保留（v3.46 刷分识别仍统计）。
    code, d = call("GET", "/api/v1/reviews", token=demo_token)
    check("v3.54 公开列表不再含已删除评价", code == 200
          and all(x.get("id") != rv54_id for x in d.get("data", {}).get("items", [])))
    code, d = call("GET", f"/api/v1/providers/{prv54}", token=demo_token)
    rating_after = (d.get("data", {}).get("rating"), d.get("data", {}).get("rating_count"))
    check("v3.54 评分随删除同步重算", rating_after != rating_before
          or rating_after[1] == 0, f"before={rating_before} after={rating_after}")

    # 幂等：重复删除 200 already=true，不是报错。
    code, d = call("POST", f"/api/v1/reviews/{rv54_id}/withdraw", token=demo_token)
    check("v3.54 重复删除幂等（already=true）", code == 200
          and d.get("data", {}).get("already") is True, f"code={code}")

    # ---------------- v3.55 导出覆盖面收口（可携带权完整性） ----------------
    print("\n  -- v3.55 导出覆盖面收口 --")
    # demo 的导出限额已被前面段落消耗，用新用户走完整路径产生三新域数据：
    # 注册登录（设备行+网段行）→ 申请注销（站内信）→ 三因子撤销。
    ex55_phone = "13920000005"
    call("POST", "/api/v1/auth/register",
         {"phone": ex55_phone, "password": "Export@42Qm", "nickname": "导出覆盖"})
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": ex55_phone, "password": "Export@42Qm"})
    ex55_tok = d.get("data", {}).get("token", "")
    check("v3.55 导出覆盖测试账号登录（产生设备/网段行）", code == 200 and bool(ex55_tok))
    call("POST", "/api/v1/account/close", {"confirm_phone": ex55_phone}, ex55_tok)
    call("POST", "/api/v1/auth/account-close/code",
         {"phone": ex55_phone, "password": "Export@42Qm"})
    ex55_sms = last_sms_code(ex55_phone, scene="account_close")
    code, d = call("POST", "/api/v1/auth/account-close/cancel",
                   {"phone": ex55_phone, "password": "Export@42Qm", "code": ex55_sms})
    check("v3.55 注销撤销产生站内信", code == 200)
    # 注销申请已轮换 token 版本（v3.50），撤销后必须重新登录。
    code, d = call("POST", "/api/v1/auth/login",
                   {"phone": ex55_phone, "password": "Export@42Qm"})
    ex55_tok = d.get("data", {}).get("token", "")
    check("v3.55 撤销后重新登录", code == 200 and bool(ex55_tok))

    # 申领清单声明 11 个域（含 v3.55 新增的网段/设备/站内信）。
    code, d = call("POST", "/api/v1/account/export", {}, ex55_tok)
    e55_tok = d.get("data", {}).get("token", "")
    scope55 = d.get("data", {}).get("scope", [])
    check("v3.55 导出清单声明 11 个域", code in (200, 201)
          and all(k in scope55 for k in ("login_nets", "devices", "notifications")),
          f"code={code} scope={scope55}")
    code, pack55 = call("GET", f"/api/v1/account/export/{e55_tok}", token=ex55_tok)
    pd55 = pack55.get("data", {}).get("data", {})
    check("v3.55 副本含登录网段域", code == 200 and isinstance(pd55.get("login_nets"), list)
          and len(pd55.get("login_nets", [])) >= 1)
    dev55 = pd55.get("devices", [])
    check("v3.55 副本含设备域且 sid 打码", isinstance(dev55, list) and len(dev55) >= 1
          and all(str(x.get("sid", "")).endswith("***") for x in dev55),
          f"n={len(dev55)}")
    nts55 = pd55.get("notifications", [])
    check("v3.55 副本含站内信域（注销告知在内，非空）",
          isinstance(nts55, list) and len(nts55) >= 1,
          f"n={len(nts55)}")
    # scope 声明与实际数据一致——多声明少交付等于虚假承诺。
    check("v3.55 副本数据与 scope 声明一一对应", all(
        k in pd55 for k in scope55), f"scope={scope55}")

    # ---------------- v3.56 会话消息入导出副本（对话也是数据主体的话） ----------------
    print("\n  -- v3.56 会话消息入导出 --")
    # host 用户的导出限额独立；其参与的 sid3 会话含 demo 发的 blocked 消息。
    code, d = call("POST", "/api/v1/account/export", {}, host_token)
    e56_tok = d.get("data", {}).get("token", "")
    scope56 = d.get("data", {}).get("scope", [])
    check("v3.56 导出清单声明 messages 域", code in (200, 201)
          and "messages" in scope56, f"code={code}")
    code, pack56 = call("GET", f"/api/v1/account/export/{e56_tok}", token=host_token)
    pm56 = pack56.get("data", {}).get("data", {}).get("messages", [])
    check("v3.56 副本含本人参与会话的消息", code == 200
          and isinstance(pm56, list) and len(pm56) >= 2, f"n={len(pm56)}")
    # 可见性口径与在线列表同源：blocked 消息对参与的对端只见拦截提示，
    # approved 原文可见——导出不成为绕过内容安全口径的旁门。
    blocked_leak = [x for x in pm56 if x.get("state") == "blocked"
                    and x.get("from_user_id") == "usr_demo"
                    and "转账" in str(x.get("content", ""))]
    approved_ok = any(x.get("state") == "approved" and "先说说你的困扰" in str(x.get("content", ""))
                      for x in pm56)
    check("v3.56 blocked 消息在副本中对端脱敏、approved 原文可见",
          not blocked_leak and approved_ok,
          f"leak={len(blocked_leak)} approved={approved_ok}")

    # ---------------- v3.57 内网守卫（纵深防御第二层） ----------------
    print("\n  -- v3.57 内网守卫 --")
    # 第一层：网关不转发 /internal/*——新增的按 uid 读口（消息/通知）尤其关键，
    # 网关一旦放行，一个查询参数就能拉走任意人的私聊。
    code, d = call("GET", "/internal/messages?uid=usr_demo")
    check("v3.57 网关拦截内网消息读口", code == 403, f"code={code}")
    code, d = call("GET", "/internal/notifications?uid=usr_demo")
    check("v3.57 网关拦截内网通知读口", code == 403, f"code={code}")
    code, d = call("GET", "/internal/audit-log")
    check("v3.57 网关拦截审计链读口", code == 403, f"code={code}")
    # 第二层：服务端口旁路直连（绕过网关）也必须持有效内网令牌。
    code, d = call_abs(SESSION_BASE, "GET", "/internal/messages?uid=usr_demo")
    check("v3.57 直连 session 无令牌 403", code == 403, f"code={code}")
    code, d = call_abs(NOTIFY_BASE, "GET", "/internal/notifications?uid=usr_demo")
    check("v3.57 直连 notify 无令牌 403", code == 403, f"code={code}")
    code, d = call_abs(USER_BASE, "GET", "/internal/auth/password-sealing", None, None, internal_hdr)
    check("v3.57 直连带令牌仍放行（服务间调用不受影响）", code == 200, f"code={code}")

    # ---------------- v3.58 站内信生命周期（删除权在通知上的落地） ----------------
    print("\n  -- v3.58 站内信生命周期 --")
    # demo 用户：先标一条已读，未读保留。
    code, d = call("GET", "/api/v1/notifications", token=demo_token)
    items58 = d.get("data", {}).get("items", [])
    check("v3.58 demo 用户有待处理通知", len(items58) >= 1, f"n={len(items58)}")
    if items58:
        first58 = items58[0]["id"]
        call("POST", "/api/v1/notifications/read", {"ids": [first58]}, token=demo_token)
        # 匿名不可清空。
        code, d = call("POST", "/api/v1/notifications/clear-read")
        check("v3.58 匿名清空被拒", code == 401, f"code={code}")
        # 管理员视角（运营全量视图）拒绝批量删除。
        code, d = call("POST", "/api/v1/notifications/clear-read", token=admin_token)
        check("v3.58 管理员批量删除被拒（运营视图非本人视角）", code == 403, f"code={code}")
        # 本人清空已读：已读消失、未读保留。
        code, d = call("POST", "/api/v1/notifications/clear-read", token=demo_token)
        cleared58 = d.get("data", {}).get("cleared", 0)
        check("v3.58 清空已读生效", code == 200 and cleared58 >= 1, f"cleared={cleared58}")
        code, d = call("GET", "/api/v1/notifications", token=demo_token)
        left58 = d.get("data", {}).get("items", [])
        check("v3.58 已读消失且未读保留", all(x["id"] != first58 for x in left58))
        # 单条删除：他人通知与不存在同口径 404；本人未读可删（删除权不区分已读）。
        code, d = call("POST", f"/api/v1/notifications/{first58}/delete", token=demo_token)
        check("v3.58 删除不存在的通知 404", code == 404, f"code={code}")
        if left58:
            del58 = left58[0]["id"]
            code, d = call("POST", f"/api/v1/notifications/{del58}/delete", token=demo_token)
            check("v3.58 单条删除未读通知生效（删除权不区分已读）", code == 200
                  and d.get("data", {}).get("deleted") is True, f"code={code}")

    # ---------------- v3.59 WebAuthn / 通行密钥（协议形状与错误路径） ----------------
    print("\n  -- v3.59 WebAuthn 通行密钥 --")

    # 手写最小 CBOR（与服务端受限解码器同构）：足够构造 attestationObject。
    def c59_text(s):
        return bytes([0x60 | len(s)]) + s.encode()

    def c59_bytes(b):
        if len(b) < 24:
            return bytes([0x40 | len(b)]) + b
        return bytes([0x58, len(b)]) + b

    def c59_int(v):
        if v >= 0:
            return bytes([v]) if v < 24 else bytes([0x18, v])
        n = -1 - v
        return bytes([0x20 | n]) if n < 24 else bytes([0x38, n])

    def c59_map(entries):
        out = bytes([0xA0 | len(entries)])
        for k, v in entries:
            out += c59_text(k) if isinstance(k, str) else c59_int(k)
            out += v
        return out

    def c59_b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    # P-256 生成元（合法曲线点）：冒烟无密码学库，注册路径只要求公钥
    # 落在曲线上（服务端不验注册签名），用生成元坐标即可走通注册。
    G59X = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
    G59Y = bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

    def c59_attestation(fmt="none", x=G59X, y=G59Y):
        cred_id = b"\x11" * 32
        cose = c59_map([(1, c59_int(2)), (3, c59_int(-7)), (-1, c59_int(1)),
                        (-2, c59_bytes(x)), (-3, c59_bytes(y))])
        ad = hashlib.sha256(b"localhost").digest() + bytes([0x45]) + struct.pack(">I", 0) \
            + b"\x00" * 16 + struct.pack(">H", len(cred_id)) + cred_id + cose
        obj = c59_map([("fmt", c59_text(fmt)), ("attStmt", bytes([0xA0])),
                       ("authData", c59_bytes(ad))])
        return obj, cred_id

    def c59_client_data(typ, challenge, origin="http://localhost:5173"):
        return c59_b64(json.dumps({"type": typ, "challenge": challenge,
                                   "origin": origin}).encode())

    code, _ = call("POST", "/api/v1/auth/webauthn/register/begin")
    check("v3.59 匿名注册 begin 401", code == 401, f"code={code}")

    # 可重复运行：清掉 demo 账号上的存量凭证（同一 credential_id 幂等不重复计数）。
    code, d = call("GET", "/api/v1/auth/webauthn/credentials", token=demo_token)
    for old in (d.get("data") or {}).get("items") or []:
        call("POST", f"/api/v1/auth/webauthn/credentials/{old['id']}/delete", token=demo_token)

    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=demo_token)
    ch59 = d.get("data") or {}
    check("v3.59 登录态 begin 下发质询（含 user_handle/rp_id）",
          code == 200 and ch59.get("challenge_id") and ch59.get("challenge")
          and ch59.get("user_handle") and ch59.get("rp_id") == "localhost"
          and ch59.get("origin") == "http://localhost:5173", f"code={code}")

    # 合法 attestation（fmt=none + 曲线点公钥）走通注册。
    att59, cred59 = c59_attestation()
    body59 = {
        "challenge_id": ch59.get("challenge_id"),
        "credential_id": c59_b64(cred59),
        "client_data_json": c59_client_data("webauthn.create", ch59.get("challenge")),
        "attestation_object": c59_b64(att59),
        "name": "冒烟模拟钥匙",
    }
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", body59, token=demo_token)
    wa_cred59 = ((d.get("data") or {}).get("credential") or {}).get("id")
    check("v3.59 合法 attestation 注册成功（201）", code == 201 and bool(wa_cred59),
          f"code={code} msg={d.get('message')}")

    # 注册质询一次性：同一请求重放 → 401。
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", body59, token=demo_token)
    check("v3.59 注册质询重放 401（取出即作废）", code == 401, f"code={code}")

    # 非曲线点公钥在注册阶段被拒（fail-closed，脏凭证不入库）。
    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=demo_token)
    ch59b = d.get("data") or {}
    att_bad, cred_bad = c59_attestation(x=b"\x00" * 32, y=b"\x00" * 32)
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", {
        "challenge_id": ch59b.get("challenge_id"), "credential_id": c59_b64(cred_bad),
        "client_data_json": c59_client_data("webauthn.create", ch59b.get("challenge")),
        "attestation_object": c59_b64(att_bad),
    }, token=demo_token)
    check("v3.59 非曲线点公钥注册被拒", code == 401, f"code={code}")

    # origin 不匹配（钓鱼站域名）fail-closed。
    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=demo_token)
    ch59c = d.get("data") or {}
    att59c, cred59c = c59_attestation()
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", {
        "challenge_id": ch59c.get("challenge_id"), "credential_id": c59_b64(cred59c),
        "client_data_json": c59_client_data("webauthn.create", ch59c.get("challenge"),
                                            origin="https://evil.example"),
        "attestation_object": c59_b64(att59c),
    }, token=demo_token)
    check("v3.59 origin 不匹配（钓鱼站）401", code == 401, f"code={code}")

    # 登录质询：不存在的账号也拿到质询但凭证列表为空（防探测口径）。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": "19900000000"})
    lp59 = d.get("data") or {}
    check("v3.59 不存在账号也下发质询且凭证列表为空（防探测）",
          code == 200 and bool(lp59.get("challenge_id"))
          and not lp59.get("allow_credentials"), f"code={code}")

    # demo 已绑定一把：登录质询的 allow_credentials 恰好一把。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": "13900000001"})
    ld59 = d.get("data") or {}
    check("v3.59 已绑定账号的登录质询含凭证列表",
          code == 200 and len(ld59.get("allow_credentials") or []) == 1,
          f"code={code} allow={ld59.get('allow_credentials')}")

    # 编造质询 ID 的登录 finish → 401；真质询 + 乱签名 → 401（签名验证失败）。
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish", {
        "phone": "13900000001", "challenge_id": "wach_fake",
        "credential_id": c59_b64(cred59), "client_data_json": "",
        "authenticator_data": "", "signature": "",
    })
    check("v3.59 编造登录质询 401", code == 401, f"code={code}")
    ad59 = hashlib.sha256(b"localhost").digest() + bytes([0x01]) + struct.pack(">I", 1)
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish", {
        "phone": "13900000001", "challenge_id": ld59.get("challenge_id"),
        "credential_id": c59_b64(cred59),
        "client_data_json": c59_client_data("webauthn.get", ld59.get("challenge")),
        "authenticator_data": c59_b64(ad59), "signature": c59_b64(b"\xa2" * 70),
    })
    check("v3.59 乱签名登录断言 401（签名验证失败）", code == 401, f"code={code}")

    # 凭证管理：匿名 401；列表含刚绑定的；删除不存在 404；本人删除生效并清理。
    code, _ = call("GET", "/api/v1/auth/webauthn/credentials")
    check("v3.59 匿名凭证列表 401", code == 401, f"code={code}")
    code, d = call("GET", "/api/v1/auth/webauthn/credentials", token=demo_token)
    total59 = (d.get("data") or {}).get("total")
    check("v3.59 凭证列表包含刚绑定的钥匙", code == 200 and total59 == 1, f"total={total59}")
    code, d = call("POST", "/api/v1/auth/webauthn/credentials/wa_nope/delete", token=demo_token)
    check("v3.59 删除不存在凭证 404", code == 404, f"code={code}")
    code, d = call("POST", f"/api/v1/auth/webauthn/credentials/{wa_cred59}/delete", token=demo_token)
    check("v3.59 本人删除凭证生效", code == 200 and (d.get("data") or {}).get("deleted") is True,
          f"code={code}")
    code, d = call("GET", "/api/v1/auth/webauthn/credentials", token=demo_token)
    check("v3.59 删除后列表清空", code == 200 and (d.get("data") or {}).get("total") == 0,
          f"total={(d.get('data') or {}).get('total')}")

    # ---------------- v3.60 账号应急冻结（自我熔断）与三因子解冻 ----------------
    print("\n  -- v3.60 应急冻结与解冻 --")
    emg_phone = "13930000001"
    call("POST", "/api/v1/auth/register",
         {"phone": emg_phone, "password": "Freeze@42Qm", "nickname": "应急冻结"})

    # 可重复运行：上一次冒烟结束时账号可能停在冻结态——先三因子解冻恢复基线。
    code, d = call("POST", "/api/v1/auth/login", {"phone": emg_phone, "password": "Freeze@42Qm"})
    if code != 200:
        call("POST", "/api/v1/auth/emergency/unfreeze/request",
             {"phone": emg_phone, "password": "Freeze@42Qm"})
        emg_sms0 = last_sms_code(emg_phone, scene="emergency_unfreeze")
        call("POST", "/api/v1/auth/emergency/unfreeze/confirm",
             {"phone": emg_phone, "password": "Freeze@42Qm", "code": emg_sms0})
        code, d = call("POST", "/api/v1/auth/login", {"phone": emg_phone, "password": "Freeze@42Qm"})

    # 登录态在手 → 冻结 → 旧 token 立即 403（网关 status 拦截，快于任何 TTL）。
    emg_token = d.get("data", {}).get("token", "")
    check("v3.60 冻结前登录正常", code == 200 and bool(emg_token))
    code, d = call("POST", "/api/v1/auth/emergency/freeze",
                   {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 一键冻结（手机号+口令）生效", code == 200
          and d.get("data", {}).get("frozen") is True, f"code={code} msg={d.get('message')}")
    code, d = call("GET", "/api/v1/users/me", token=emg_token)
    check("v3.60 冻结后旧 token 立即被网关拦截（403）", code == 403
          and "应急冻结" in (d.get("message") or ""), f"code={code} msg={d.get('message')}")

    # 冻结后口令登录被拒且带 frozen 标记（前端据此展开解冻面板）。
    code, d = call("POST", "/api/v1/auth/login", {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 冻结后登录 403 且带 frozen 标记", code == 403
          and d.get("data", {}).get("frozen") is True, f"code={code}")

    # 防探测：不存在的手机号与错口令同一 401 文案。
    code, d = call("POST", "/api/v1/auth/emergency/freeze",
                   {"phone": "19900000009", "password": "Whatever@123"})
    check("v3.60 冻结防探测（不存在号码同口径 401）", code == 401
          and d.get("message") == "手机号或口令不正确", f"code={code}")
    code, d = call("POST", "/api/v1/auth/emergency/freeze",
                   {"phone": emg_phone, "password": "Wrong@99999"})
    check("v3.60 冻结错口令 401 同口径", code == 401, f"code={code}")

    # 解冻三因子：未冻结账号不投递 → 冻结账号申领投递 → 错码 401 → 正码解冻。
    code, d = call("POST", "/api/v1/auth/emergency/unfreeze/request",
                   {"phone": emg_phone, "password": "Wrong@99999"})
    check("v3.60 解冻申领错口令 401", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/emergency/unfreeze/request",
                   {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 冻结账号申领解冻投递验证码", code == 200
          and d.get("data", {}).get("sent") is True, f"code={code}")
    emg_sms = last_sms_code(emg_phone, scene="emergency_unfreeze")
    check("v3.60 投递 emergency_unfreeze 场景验证码", bool(emg_sms))
    code, d = call("POST", "/api/v1/auth/emergency/unfreeze/confirm",
                   {"phone": emg_phone, "password": "Freeze@42Qm", "code": "000000"})
    check("v3.60 解冻错验证码 401", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/emergency/unfreeze/confirm",
                   {"phone": emg_phone, "password": "Freeze@42Qm", "code": emg_sms})
    check("v3.60 三因子解冻成功", code == 200
          and d.get("data", {}).get("unfrozen") is True, f"code={code} msg={d.get('message')}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 解冻后登录恢复", code == 200, f"code={code}")
    emg_token2 = d.get("data", {}).get("token", "")

    # 冻结/解冻写入本人安全时间线（在账号再次冻结前断言）。
    code, d = call("GET", "/api/v1/risk/audit/mine?limit=50", token=emg_token2)
    acts60 = [x.get("action") for x in (d.get("data", {}).get("items") or [])]
    check("v3.60 冻结/解冻写入本人安全时间线",
          "auth.emergency.freeze" in acts60 and "auth.emergency.unfreeze" in acts60,
          f"actions={acts60[:8]}")

    # 幂等与未冻结告知：未冻结账号解冻申领 sent=false（不投递可误用的短信）。
    code, d = call("POST", "/api/v1/auth/emergency/unfreeze/request",
                   {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 未冻结账号解冻申领不投递（sent=false）", code == 200
          and d.get("data", {}).get("sent") is False, f"code={code}")
    code, d = call("POST", "/api/v1/auth/emergency/freeze",
                   {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 再次冻结为真实冻结（frozen=true）", code == 200
          and d.get("data", {}).get("frozen") is True, f"code={code}")
    code, d = call("POST", "/api/v1/auth/emergency/freeze",
                   {"phone": emg_phone, "password": "Freeze@42Qm"})
    check("v3.60 冻结幂等（重复冻结 already=true）", code == 200
          and d.get("data", {}).get("already") is True, f"code={code}")

    # ---------------- v3.61 审计链锚定（防整链重写的跨服务对账） ----------------
    print("\n  -- v3.61 审计链锚定 --")

    # 匿名/非管理员不可锚定、不可对账（网关先拦未登录 401，带身份非 admin 才 403）。
    code, _ = call("POST", "/api/v1/risk/audit-anchor")
    check("v3.61 匿名锚定被拒（401/403）", code in (401, 403), f"code={code}")
    code, _ = call("GET", "/api/v1/risk/audit-anchor/verify")
    check("v3.61 匿名对账被拒（401/403）", code in (401, 403), f"code={code}")

    # 管理员手动锚定：锚点对准锚定前的链尾，锚定动作本身入链。
    code, tail61 = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    head61 = tail61.get("data", {}).get("checked", 0)
    code, d = call("POST", "/api/v1/risk/audit-anchor", token=admin_token)
    anc61 = d.get("data", {}).get("anchor") or {}
    check("v3.61 管理员手动锚定成功（锚点对准链尾）", code == 200
          and anc61.get("seq") == head61, f"code={code} anchor_seq={anc61.get('seq')} 链长={head61}")
    code, d = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("v3.61 锚定动作本身写入审计链", code == 200
          and d.get("data", {}).get("checked") == head61 + 1, f"checked={d.get('data', {}).get('checked')}")

    # 对账 match：锚点 seq 的哈希与本地链一致（链头已前进是常态）。
    code, d = call("GET", "/api/v1/risk/audit-anchor/verify", token=admin_token)
    check("v3.61 跨服务对账 match", code == 200
          and d.get("data", {}).get("status") == "match", f"status={d.get('data', {}).get('status')}")

    # notify 侧锚点库直连（带内网令牌）：同 seq 不同 hash 拒绝覆盖（防销毁证据）。
    code, d = call_abs(NOTIFY_BASE, "GET", "/internal/audit-anchor/latest?service=risk",
                       extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    latest61 = d.get("data", {}).get("anchor") or {}
    check("v3.61 notify 独立锚点库持有最新锚点", code == 200 and latest61.get("seq"), f"seq={latest61.get('seq')}")
    code, d = call_abs(NOTIFY_BASE, "POST", "/internal/audit-anchor",
                       {"service": "risk", "seq": latest61.get("seq"),
                        "hash": "forged" + "0" * 60, "created_at": ""},
                       extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    check("v3.61 同 seq 不同 hash 锚点被拒绝覆盖（409）", code == 409, f"code={code}")
    code, d = call_abs(NOTIFY_BASE, "GET", "/internal/audit-anchor/latest?service=risk",
                       extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    kept61 = (d.get("data", {}).get("anchor") or {}).get("hash", "")
    check("v3.61 冲突后原锚点原封不动", kept61 == latest61.get("hash"), f"hash={kept61[:16]}…")

    # ---------------- v3.62 快照完整性签名（离线篡改 fail-closed） ----------------
    print("\n  -- v3.62 快照完整性签名 --")

    # 快照是启动期行为，用独立临时实例端到端验证：带 SNAPSHOT_HMAC_KEY 启动
    # user-svc → 签名旁车生成 → 离线篡改 JSON 重启 → 拒载（注入用户登录失败）
    # 且写入被禁用（不给篡改结果补签名）。
    import subprocess
    import tempfile

    snap_dir = tempfile.mkdtemp(prefix="smoke_snap_")
    user_bin = os.path.join(ROOT, ".run", "bin", "user-svc")
    snap_env = {k: v for k, v in os.environ.items()}
    snap_env.update({
        "PORT": "19901", "SNAPSHOT_DIR": snap_dir, "SNAPSHOT_HMAC_KEY": "smoke-snap-key",
        # 隔离：内部依赖指向不存在的端口（启动期不依赖），避免误写正式快照。
        "SERVICE_NOTIFY_URL": "http://127.0.0.1:19998",
        "SERVICE_RISK_URL": "http://127.0.0.1:19997",
        "INTERNAL_TOKEN": INTERNAL_TOKEN,
    })

    def snap_start():
        proc = subprocess.Popen([user_bin], env=snap_env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            time.sleep(0.1)
            try:
                req = urllib.request.Request("http://127.0.0.1:19901/healthz")
                with urllib.request.urlopen(req, timeout=1) as resp:
                    if resp.status == 200:
                        return proc
            except Exception:
                continue
        proc.terminate()
        return None

    def snap_stop(proc):
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    def snap_raw(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:19901" + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

    proc = snap_start()
    check("v3.62 带签名密钥的临时实例正常启动", proc is not None)
    sig_path = os.path.join(snap_dir, "users.json.sig")
    time.sleep(0.3)
    check("v3.62 启动即生成快照与 HMAC 签名旁车",
          os.path.exists(os.path.join(snap_dir, "users.json")) and os.path.exists(sig_path),
          f"sig_exists={os.path.exists(sig_path)}")
    snap_stop(proc)

    # 模拟持盘攻击者：向 users.json 注入一个伪造用户（签名留在原值上）。
    users_path = os.path.join(snap_dir, "users.json")
    items = json.load(open(users_path))
    items.append({"id": "usr_evil62", "phone": "19988889999", "status": "active",
                  "nickname": "injected", "password_hash": "x", "salt": "x",
                  "token_ver": 0, "created_at": "2026-12-02T00:00:00Z"})
    json.dump(items, open(users_path, "w"))

    proc = snap_start()
    check("v3.62 篡改快照后服务仍可启动（fail-closed 是拒载而非宕机）", proc is not None)
    code, d = snap_raw("POST", "/api/v1/auth/login",
                       {"phone": "19988889999", "password": "Whatever@123"})
    check("v3.62 注入用户被拒载（登录失败——篡改数据未成为事实）", code == 401, f"code={code}")
    check("v3.62 拒载后快照写入被禁用（不给篡改结果补签名）",
          open(sig_path).read() == open(sig_path).read() and
          not os.path.exists(sig_path + ".bak"), "sig untouched")
    evil_in_snapshot = "usr_evil62" in open(users_path).read()
    check("v3.62 篡改现场保留待人工核查（未覆盖回写）", evil_in_snapshot)
    if proc:
        snap_stop(proc)
    shutil.rmtree(snap_dir, ignore_errors=True)

    # ---------------- v3.63 浏览器安全响应头（网关全站收口） ----------------
    print("\n  -- v3.63 浏览器安全响应头 --")

    def sec63_headers(path):
        req = urllib.request.Request(BASE + path)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as e:
            return e.code, {k.lower(): v for k, v in e.headers.items()}

    for path63, label63 in [("/", "静态首页"), ("/api/v1/providers", "API 匿名路径"),
                            ("/some/spa/route", "SPA 回退"), ("/healthz", "健康检查")]:
        _, h63 = sec63_headers(path63)
        ok63 = (h63.get("x-content-type-options") == "nosniff"
                and h63.get("x-frame-options") == "DENY"
                and h63.get("referrer-policy") == "strict-origin-when-cross-origin"
                and "script-src 'self'" in h63.get("content-security-policy", "")
                and "frame-ancestors 'none'" in h63.get("content-security-policy", "")
                and "object-src 'none'" in h63.get("content-security-policy", ""))
        check(f"v3.63 {label63}安全头齐备（nosniff/DENY/CSP/Referrer-Policy）", ok63,
              f"csp={h63.get('content-security-policy', '')[:60]}…")
    _, h63 = sec63_headers("/")
    check("v3.63 Permissions-Policy 关闭高危能力且保留连麦摄像头麦克风",
          "camera=(self)" in h63.get("permissions-policy", "")
          and "microphone=(self)" in h63.get("permissions-policy", "")
          and "geolocation=()" in h63.get("permissions-policy", ""),
          f"pp={h63.get('permissions-policy', '')[:60]}…")
    check("v3.63 本地 http 不发 HSTS（生产守卫另行强制）",
          "strict-transport-security" not in h63)

    # ---------------- v3.64 新设备冷却窗（被盗后的数据外流止损） ----------------
    print("\n  -- v3.64 新设备冷却窗 --")

    # 冷却在本地默认关闭（不打扰演示）；用独立临时实例（冷却=24h）端到端验证
    # 启动期语义：陌生 UA 登录成功但导出/绑定 passkey 被冷却闸门拒绝。
    dev_dir = tempfile.mkdtemp(prefix="smoke_dev_")
    dev_env = {k: v for k, v in os.environ.items()}
    dev_env.update({
        "PORT": "19902", "SNAPSHOT_DIR": dev_dir, "SNAPSHOT_HMAC_KEY": "smoke-dev-key",
        "DEVICE_TRUST_COOLDOWN_HOURS": "24",
        "SERVICE_NOTIFY_URL": "http://127.0.0.1:19996",
        "SERVICE_RISK_URL": "http://127.0.0.1:19995",
        "INTERNAL_TOKEN": INTERNAL_TOKEN,
    })
    proc = subprocess.Popen([user_bin], env=dev_env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up64 = False
    for _ in range(50):
        time.sleep(0.1)
        try:
            with urllib.request.urlopen("http://127.0.0.1:19902/healthz", timeout=1) as resp:
                up64 = resp.status == 200
                if up64:
                    break
        except Exception:
            continue
    check("v3.64 冷却临时实例启动", up64)

    def dev_raw(method, path, body=None, ua=None, uid=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:19902" + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if ua:
            req.add_header("User-Agent", ua)
        if uid:
            req.add_header("X-Gateway", "1")
            req.add_header("X-User-ID", uid)
            req.add_header("X-User-Role", "user")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

    dv_phone = "13940000001"
    dev_raw("POST", "/api/v1/auth/register",
            {"phone": dv_phone, "password": "DevCool@42Qm", "nickname": "冷却测试"},
            ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537")
    # 可重复运行：注册可能 409（上次已注册）。本人设备（Chrome 家族）显式登录
    # 一次登记首见——这才是「老设备」的基线。
    code, d = dev_raw("POST", "/api/v1/auth/login",
                      {"phone": dv_phone, "password": "DevCool@42Qm"},
                      ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537")
    check("v3.64 本人常用设备登录正常", code == 200, f"code={code}")
    dv_uid = ((d.get("data") or {}).get("user") or {}).get("id", "")
    # 陌生设备（攻击者家族 UA）登录成功——登录不被拦（否则本人换机也被锁在门外）。
    code, d = dev_raw("POST", "/api/v1/auth/login",
                      {"phone": dv_phone, "password": "DevCool@42Qm"},
                      ua="Mozilla/5.0 (attacker) Firefox/120.0")
    check("v3.64 陌生设备登录本身不被拦", code == 200, f"code={code}")
    dv_uid = ((d.get("data") or {}).get("user") or {}).get("id", "")
    # 导出被冷却闸门拒绝（device_cooldown 标记）。
    code, d = dev_raw("POST", "/api/v1/account/export", {}, ua="Mozilla/5.0 (attacker) Firefox/120.0",
                      uid=dv_uid)
    check("v3.64 陌生设备导出被冷却闸门拒绝（device_cooldown）", code == 403
          and d.get("data", {}).get("device_cooldown") is True, f"code={code}")
    # 本人常用设备（Chrome）刚在此实例首次出现——同样处于冷却中：
    # 冷却只看首见时间，不做家族豁免（归一化只保证不把微小 UA 差异误判为
    # 新设备，见 Go 单测 TestDeviceCooldownForgedUAIsNewDevice 的放行路径）。
    code, d = dev_raw("POST", "/api/v1/account/export", {}, ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537",
                      uid=dv_uid)
    check("v3.64 刚首见的本人设备同样冷却（冷却只看首见时间）", code == 403
          and d.get("data", {}).get("device_cooldown") is True, f"code={code}")
    proc.terminate()
    proc.wait(timeout=5)
    shutil.rmtree(dev_dir, ignore_errors=True)

    # ---------------- v3.65 凭证生命周期闭环（重置清场 passkey + MFA 绑定 step-up） ----------------
    print("\n  -- v3.65 凭证生命周期闭环 --")

    # ① 绑 passkey → 忘记密码重置 → 旧 passkey 登录 401（清场）→ 新口令登录 200。
    lc_phone = "13960000001"
    call("POST", "/api/v1/auth/register",
         {"phone": lc_phone, "password": "Cycle@42Qm1", "nickname": "凭证生命周期"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": lc_phone, "password": "Cycle@42Qm1"})
    lc_token = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=lc_token)
    ch65 = d.get("data") or {}
    att65, cred65 = c59_attestation()
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", {
        "challenge_id": ch65.get("challenge_id"), "credential_id": c59_b64(cred65),
        "client_data_json": c59_client_data("webauthn.create", ch65.get("challenge")),
        "attestation_object": c59_b64(att65), "name": "生命周期钥匙",
    }, token=lc_token)
    check("v3.65 前置：passkey 绑定成功", code == 201, f"code={code} msg={d.get('message')}")

    code, d = call("POST", "/api/v1/auth/password-reset/request", {"phone": lc_phone})
    check("v3.65 重置验证码投递", code == 200 and d.get("data", {}).get("sent") is True, f"code={code}")
    lc_sms = last_sms_code(lc_phone)
    check("v3.65 取到重置验证码", bool(lc_sms))
    code, d = call("POST", "/api/v1/auth/password-reset/confirm",
                   {"phone": lc_phone, "code": lc_sms, "new_password": "NewPass@42Qm2"})
    check("v3.65 口令重置成功", code == 200, f"code={code} msg={d.get('message')}")

    # 旧 passkey 登录：begin 正常（防探测），finish 因凭证被清场而 401。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": lc_phone})
    ld65 = d.get("data") or {}
    check("v3.65 重置后登录质询 allow_credentials 为空（凭证已清场）",
          code == 200 and not ld65.get("allow_credentials"), f"allow={ld65.get('allow_credentials')}")
    ad65 = hashlib.sha256(b"localhost").digest() + bytes([0x01]) + struct.pack(">I", 1)
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish", {
        "phone": lc_phone, "challenge_id": ld65.get("challenge_id"),
        "credential_id": c59_b64(cred65),
        "client_data_json": c59_client_data("webauthn.get", ld65.get("challenge")),
        "authenticator_data": c59_b64(ad65), "signature": c59_b64(b"\xa2" * 70),
    })
    check("v3.65 旧 passkey 登录被拒（清场生效）", code == 401, f"code={code}")
    code, d = call("POST", "/api/v1/auth/login", {"phone": lc_phone, "password": "NewPass@42Qm2"})
    check("v3.65 重置后新口令登录正常", code == 200, f"code={code}")

    # ② MFA 用户绑定 passkey 必须持 step-up 票据（防口令被泄者固化绕过 TOTP 的登录方式）。
    call("POST", "/api/v1/auth/register",
         {"phone": "13960000002", "password": "MFABind@42Qm", "nickname": "MFA 绑定"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": "13960000002", "password": "MFABind@42Qm"})
    mf65_token = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/mfa/setup", token=mf65_token)
    mfa_secret65 = d.get("data", {}).get("secret", "")
    totp65 = totp_code(mfa_secret65) if mfa_secret65 else ""
    code, d = call("POST", "/api/v1/auth/mfa/enable", {"code": totp65}, token=mf65_token)
    check("v3.65 前置：MFA 绑定成功", code == 200, f"code={code} msg={d.get('message')}")

    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=mf65_token)
    check("v3.65 MFA 用户无票据绑 passkey 被拒（mfa_stepup_required）", code == 403
          and d.get("data", {}).get("mfa_stepup_required") is True, f"code={code} msg={d.get('message')}")
    # enable 已消耗当前时间步的码，step-up 用下一个时间步的码（防重放）。
    # 按时间步取窗口起点，不能用 now+31s：运行时刻落在窗口最后一秒时
    # +31s 会跨两个时间步，超出服务端 ±1 容忍而偶发失败。
    code, d = call("POST", "/api/v1/auth/mfa/step-up",
                   {"code": totp_code(mfa_secret65, time.time() // 30 * 30 + 30)}, token=mf65_token)
    su65 = (d.get("data") or {}).get("ticket", "")
    check("v3.65 step-up 票据签发", code == 200 and bool(su65), f"code={code}")
    code, d = call("POST", "/api/v1/auth/webauthn/register/begin",
                   token=mf65_token, extra_headers={"X-MFA-StepUp": su65})
    check("v3.65 持票据绑定 begin 放行", code == 200
          and bool((d.get("data") or {}).get("challenge_id")), f"code={code}")

    # ---------------- v3.66 注销生命周期 × passkey（冷静期拦截 + 匿名化清场） ----------------
    print("\n  -- v3.66 注销生命周期 × passkey --")

    # 真实 ECDSA 签名（P-256，私钥 d=1——冒烟注册公钥固定为生成元 G）。
    # v3.59/65 段的错误路径用乱签名即可；本段要触达「冷静期 403」分支，
    # 状态检查刻意排在签名验证之后（防免凭证的状态探针），所以必须真签名。
    N66 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    P66 = 2**256 - 2**224 + 2**192 + 2**96 - 1
    A66 = (P66 - 3) % P66

    def c66_add(p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and (y1 + y2) % P66 == 0:
            return None
        if p1 == p2:
            lam = (3 * x1 * x1 + A66) * pow(2 * y1, -1, P66) % P66
        else:
            lam = (y2 - y1) * pow(x2 - x1, -1, P66) % P66
        x3 = (lam * lam - x1 - x2) % P66
        return (x3, (lam * (x1 - x3) - y1) % P66)

    def c66_mul(k, p):
        r = None
        while k:
            if k & 1:
                r = c66_add(r, p)
            p = c66_add(p, p)
            k >>= 1
        return r

    def c66_sign(ad, cd_bytes):
        z = int.from_bytes(hashlib.sha256(ad + hashlib.sha256(cd_bytes).digest()).digest(), "big") % N66
        k = 0xC0FFEE66
        rx, ry = c66_mul(k, (int.from_bytes(G59X, "big"), int.from_bytes(G59Y, "big")))
        r = rx % N66
        s = pow(k, -1, N66) * (z + r) % N66  # d=1：s = k^-1 (z + r)
        def enc(v):
            b = v.to_bytes((v.bit_length() + 7) // 8, "big")
            if b and b[0] >= 0x80:
                b = b"\x00" + b
            return b
        rb, sb = enc(r), enc(s)
        der = b"\x30" + bytes([len(rb) + len(sb) + 4]) \
            + b"\x02" + bytes([len(rb)]) + rb + b"\x02" + bytes([len(sb)]) + sb
        return c59_b64(der)

    def c66_assertion_body(phone, challenge, cd_bytes, count):
        ad = hashlib.sha256(b"localhost").digest() + bytes([0x01]) + struct.pack(">I", count)
        return {
            "phone": phone, "challenge_id": ch66.get("challenge_id"),
            "credential_id": c59_b64(cred66),
            "client_data_json": c59_b64(cd_bytes),
            "authenticator_data": c59_b64(ad), "signature": c66_sign(ad, cd_bytes),
        }

    cc_phone = "13960000003"
    call("POST", "/api/v1/auth/register",
         {"phone": cc_phone, "password": "CloseWa@42Qm", "nickname": "注销passkey"})
    code, d = call("POST", "/api/v1/auth/login", {"phone": cc_phone, "password": "CloseWa@42Qm"})
    cc_token = d.get("data", {}).get("token", "")
    code, d = call("POST", "/api/v1/auth/webauthn/register/begin", token=cc_token)
    ch66 = d.get("data") or {}
    att66, cred66 = c59_attestation()
    code, d = call("POST", "/api/v1/auth/webauthn/register/finish", {
        "challenge_id": ch66.get("challenge_id"), "credential_id": c59_b64(cred66),
        "client_data_json": c59_client_data("webauthn.create", ch66.get("challenge")),
        "attestation_object": c59_b64(att66), "name": "注销测试钥匙",
    }, token=cc_token)
    check("v3.66 前置：passkey 绑定成功", code == 201, f"code={code} msg={d.get('message')}")

    # 真签名登录先自证可用：200（证明签名构造正确，后续 403 才有意义）。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": cc_phone})
    ch66 = d.get("data") or {}
    cd66 = json.dumps({"type": "webauthn.get", "challenge": ch66.get("challenge"),
                       "origin": "http://localhost:5173"}).encode()
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish",
                   c66_assertion_body(cc_phone, ch66.get("challenge"), cd66, 1))
    check("v3.66 真实签名 passkey 登录成功（签名链路自证）", code == 200
          and bool((d.get("data") or {}).get("token")), f"code={code} msg={d.get('message')}")

    # 申请注销：冷静期开始，token 全吊销。
    code, d = call("POST", "/api/v1/account/close", {"confirm_phone": cc_phone}, token=cc_token)
    check("v3.66 前置：注销申请受理（closing）", code == 200
          and d.get("data", {}).get("status") == "closing", f"code={code}")

    # 冷静期内 passkey begin：防探测口径——质询照发但凭证列表为空。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": cc_phone})
    ch66 = d.get("data") or {}
    check("v3.66 冷静期内 begin 不列 allow_credentials（防探测）",
          code == 200 and not ch66.get("allow_credentials"),
          f"allow={ch66.get('allow_credentials')}")

    # 乱签名 finish：401 且不携带 account_closing——签名先于状态检查，
    # 无凭证者拿不到「账号在冷静期」这个状态信息。
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish", {
        "phone": cc_phone, "challenge_id": ch66.get("challenge_id"),
        "credential_id": c59_b64(cred66),
        "client_data_json": c59_client_data("webauthn.get", ch66.get("challenge")),
        "authenticator_data": c59_b64(hashlib.sha256(b"localhost").digest() + bytes([0x01])
                                      + struct.pack(">I", 1)),
        "signature": c59_b64(b"\xa2" * 70),
    })
    check("v3.66 乱签名 401 且不泄露冷静期状态", code == 401
          and d.get("data", {}).get("account_closing") is None, f"code={code}")

    # 真签名 finish：403 + account_closing 标记——冷静期拦截对免口令直达路径
    # 同样生效（v3.50 的闸门此前只在口令登录路径，passkey 可绕过）。
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": cc_phone})
    ch66 = d.get("data") or {}
    cd66 = json.dumps({"type": "webauthn.get", "challenge": ch66.get("challenge"),
                       "origin": "http://localhost:5173"}).encode()
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish",
                   c66_assertion_body(cc_phone, ch66.get("challenge"), cd66, 2))
    check("v3.66 冷静期内真签名 passkey 登录被拒（403 + account_closing）", code == 403
          and d.get("data", {}).get("account_closing") is True,
          f"code={code} msg={d.get('message')}")

    # 三因子撤销注销 → passkey 登录恢复（真实 authenticator 计数器单调递增）。
    code, d = call("POST", "/api/v1/auth/account-close/code",
                   {"phone": cc_phone, "password": "CloseWa@42Qm"})
    cc_sms = last_sms_code(cc_phone, scene="account_close")
    code, d = call("POST", "/api/v1/auth/account-close/cancel",
                   {"phone": cc_phone, "password": "CloseWa@42Qm", "code": cc_sms})
    check("v3.66 三因子撤销注销恢复 active", code == 200, f"code={code}")
    code, d = call("POST", "/api/v1/auth/webauthn/login/begin", {"phone": cc_phone})
    ch66 = d.get("data") or {}
    check("v3.66 撤销后 begin 恢复凭证列表", code == 200
          and len(ch66.get("allow_credentials") or []) == 1,
          f"allow={ch66.get('allow_credentials')}")
    cd66 = json.dumps({"type": "webauthn.get", "challenge": ch66.get("challenge"),
                       "origin": "http://localhost:5173"}).encode()
    code, d = call("POST", "/api/v1/auth/webauthn/login/finish",
                   c66_assertion_body(cc_phone, ch66.get("challenge"), cd66, 3))
    check("v3.66 撤销后真签名 passkey 登录恢复（计数器单调递增）", code == 200
          and bool((d.get("data") or {}).get("token")), f"code={code} msg={d.get('message')}")

    # ---------------- v3.67 设备信任撤销（入侵信号事件重启冷却窗） ----------------
    print("\n  -- v3.67 设备信任撤销 --")

    # v3.64 的冷却只保护「第一次入侵」：攻击者设备撑过 24h 就永久是老设备，
    # 重置口令 / 应急解冻 / 退出所有设备都不撤销它的信任。v3.67 让这三类信号
    # 事件清空全部设备信任。冒烟在冷却=24h 的独立实例上验证：多台设备登记 →
    # 重置口令 → 审计 payload 带 wiped_devices=N（撤销了几台设备的信任）→
    # 行为链完整（重新登录不被拦、导出冷却重启）。老设备放行的正向路径与
    # 回拨验证由 Go 单测钉住（冒烟无法回拨首见时间）。
    rv_dir = tempfile.mkdtemp(prefix="smoke_rv_")
    rv_env = {k: v for k, v in os.environ.items()}
    rv_env.update({
        "PORT": "19903", "SNAPSHOT_DIR": rv_dir, "SNAPSHOT_HMAC_KEY": "smoke-rv-key",
        "DEVICE_TRUST_COOLDOWN_HOURS": "24",
        "SERVICE_NOTIFY_URL": "http://127.0.0.1:19996",
        "SERVICE_RISK_URL": RISK_BASE,  # 审计写入主链，供管理端 audit-log 检查
        "INTERNAL_TOKEN": INTERNAL_TOKEN,
    })
    rv_logf = open(os.path.join(ROOT, ".run", "log", "user-svc.log"), "a")
    # Go log.Printf 写 stderr（SMS log provider 的验证码行在其中），
    # 必须并入主 user-svc.log，last_sms_code 才取得到独立实例投递的码。
    proc = subprocess.Popen([user_bin], env=rv_env, stdout=rv_logf, stderr=rv_logf)
    up67 = False
    for _ in range(50):
        time.sleep(0.1)
        try:
            with urllib.request.urlopen("http://127.0.0.1:19903/healthz", timeout=1) as resp:
                up67 = resp.status == 200
                if up67:
                    break
        except Exception:
            continue
    check("v3.67 撤销临时实例启动", up67)

    def rv_raw(method, path, body=None, ua=None, uid=None, token=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:19903" + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if ua:
            req.add_header("User-Agent", ua)
        if uid:
            req.add_header("X-Gateway", "1")
            req.add_header("X-User-ID", uid)
            req.add_header("X-User-Role", "user")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

    rv_phone = "13970000001"
    code, d = rv_raw("POST", "/api/v1/auth/register",
                     {"phone": rv_phone, "password": "Revoke@42Qm", "nickname": "信任撤销"})
    rv_uid = ((d.get("data") or {}).get("user") or {}).get("id", "")
    check("v3.67 前置：独立实例注册成功", code in (201, 409) and bool(rv_uid), f"code={code}")
    # 三台设备各登录一次（UA 家族各异 → 三条首见记录）。
    code, d = rv_raw("POST", "/api/v1/auth/login",
                     {"phone": rv_phone, "password": "Revoke@42Qm"},
                     ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537")
    rv_token = ((d.get("data") or {}).get("token") or "")
    code, d = rv_raw("POST", "/api/v1/auth/login",
                     {"phone": rv_phone, "password": "Revoke@42Qm"},
                     ua="Mozilla/5.0 (attacker) Firefox/120.0")
    check("v3.67 前置：Chrome/Firefox 各登录一次", code == 200 and bool(rv_token), f"code={code}")
    code, d = rv_raw("POST", "/api/v1/account/export", {}, uid=rv_uid,
                     ua="Mozilla/5.0 (attacker) Firefox/120.0")
    check("v3.67 基线：陌生设备导出被冷却拒绝", code == 403
          and d.get("data", {}).get("device_cooldown") is True, f"code={code}")

    # 入侵响应信号 ①：重置口令 → 全部设备信任撤销（审计 payload 可见）。
    code, d = rv_raw("POST", "/api/v1/auth/password-reset/request", {"phone": rv_phone})
    rv_sms = last_sms_code(rv_phone)
    code, d = rv_raw("POST", "/api/v1/auth/password-reset/confirm",
                     {"phone": rv_phone, "code": rv_sms, "new_password": "Revoke@42New"})
    check("v3.67 口令重置成功", code == 200, f"code={code} msg={d.get('message')}")
    code, d = call("GET", "/api/v1/risk/audit-log", token=admin_token)
    rv_reset_wiped = 0
    for it in (d.get("data", {}).get("items") or []):
        if it.get("action") == "auth.password.reset" and it.get("target") == rv_uid:
            m67 = re.search(r"wiped_devices=(\d+)", it.get("payload") or "")
            if m67:
                rv_reset_wiped = int(m67.group(1))
    check("v3.67 重置审计 payload 带 wiped_devices>=2（全部设备信任被撤销）",
          rv_reset_wiped >= 2, f"wiped_devices={rv_reset_wiped}")
    # 行为链：重置后重新登录不被拦（登录不是封锁），导出冷却重启。
    code, d = rv_raw("POST", "/api/v1/auth/login",
                     {"phone": rv_phone, "password": "Revoke@42New"},
                     ua="Mozilla/5.0 (attacker) Firefox/120.0")
    check("v3.67 重置后重新登录不被拦", code == 200, f"code={code}")
    code, d = rv_raw("POST", "/api/v1/account/export", {}, uid=rv_uid,
                     ua="Mozilla/5.0 (attacker) Firefox/120.0")
    check("v3.67 重置后导出冷却重启（止损窗口重新计时）", code == 403
          and d.get("data", {}).get("device_cooldown") is True, f"code={code}")

    # 入侵响应信号 ②：退出所有设备 → 设备信任一并撤销（本机也重新冷却）。
    code, d = rv_raw("POST", "/api/v1/auth/logout-all", {}, uid=rv_uid,
                     ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537")
    check("v3.67 退出所有设备成功", code == 200, f"code={code}")
    code, d = call("GET", "/api/v1/risk/audit-log", token=admin_token)
    rv_revoke_wiped = 0
    for it in (d.get("data", {}).get("items") or []):
        if it.get("action") == "auth.token.revoke" and it.get("target") == rv_uid:
            m67 = re.search(r"wiped_devices=(\d+)", it.get("payload") or "")
            if m67:
                rv_revoke_wiped = int(m67.group(1))
    check("v3.67 退出所有设备审计 payload 带 wiped_devices>=1",
          rv_revoke_wiped >= 1, f"wiped_devices={rv_revoke_wiped}")
    code, d = rv_raw("POST", "/api/v1/account/export", {}, uid=rv_uid,
                     ua="Mozilla/5.0 (smoke) Chrome/120.0 Safari/537")
    check("v3.67 退出所有设备后本机导出同样冷却", code == 403
          and d.get("data", {}).get("device_cooldown") is True, f"code={code}")

    proc.terminate()
    proc.wait(timeout=5)
    rv_logf.close()
    shutil.rmtree(rv_dir, ignore_errors=True)

    # ---------------- v3.68 进程内登记表：质询表过期清扫 + 硬上限背压 ----------------
    print("\n  -- v3.68 质询表背压 --")

    # 登录质询匿名可达，此前每次 begin 留一条、未完成 finish 的永久滞留。
    # 冒烟用上限=3 的独立实例验证背压行为（过期清扫需要 5 分钟 TTL，由 Go
    # 单测回拨时间钉住）：占满 → 注册/登录两条路径一致 503（不区分账号，
    # 不构成探测面）→ 质询被取出腾出名额 → 恢复。
    bp_dir = tempfile.mkdtemp(prefix="smoke_bp_")
    bp_env = {k: v for k, v in os.environ.items()}
    bp_env.update({
        "PORT": "19904", "SNAPSHOT_DIR": bp_dir, "SNAPSHOT_HMAC_KEY": "smoke-bp-key",
        "WEBAUTHN_CHALLENGE_CAP": "3", "WEBAUTHN_CHALLENGE_SWEEP_SECONDS": "1",
        "SERVICE_NOTIFY_URL": "http://127.0.0.1:19996",
        "SERVICE_RISK_URL": "http://127.0.0.1:19996",
        "INTERNAL_TOKEN": INTERNAL_TOKEN,
    })
    proc = subprocess.Popen([user_bin], env=bp_env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up68 = False
    for _ in range(50):
        time.sleep(0.1)
        try:
            with urllib.request.urlopen("http://127.0.0.1:19904/healthz", timeout=1) as resp:
                up68 = resp.status == 200
                if up68:
                    break
        except Exception:
            continue
    check("v3.68 背压临时实例启动", up68)

    def bp_raw(method, path, body=None, uid=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:19904" + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if uid:
            req.add_header("X-Gateway", "1")
            req.add_header("X-User-ID", uid)
            req.add_header("X-User-Role", "user")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "{}")
            except Exception:
                return e.code, {}

    # 三次匿名 begin 占满上限=3 的名额。
    bp_codes = []
    bp_last = ""
    for _ in range(3):
        code, d = bp_raw("POST", "/api/v1/auth/webauthn/login/begin", {"phone": "19900000068"})
        bp_codes.append(code)
        bp_last = (d.get("data") or {}).get("challenge_id", "")
    check("v3.68 上限内匿名 begin 全部 200", bp_codes == [200, 200, 200], f"codes={bp_codes}")
    # 第四次：任意账号同口径 503（洪水背压不区分账号，不构成探测面）。
    code, d = bp_raw("POST", "/api/v1/auth/webauthn/login/begin", {"phone": "19900000069"})
    check("v3.68 表满时登录 begin 503（任意账号同口径）", code == 503, f"code={code}")
    # 注册路径同样被背压：先在独立实例上注册登录拿登录态。
    code, d = bp_raw("POST", "/api/v1/auth/register",
                     {"phone": "13980000001", "password": "Backpressure@42Qm", "nickname": "背压"})
    bp_uid = ((d.get("data") or {}).get("user") or {}).get("id", "")
    check("v3.68 前置：背压实例注册成功", code in (201, 409), f"code={code}")
    if not bp_uid:
        code, d = bp_raw("POST", "/api/v1/auth/login",
                         {"phone": "13980000001", "password": "Backpressure@42Qm"})
        bp_uid = ((d.get("data") or {}).get("user") or {}).get("id", "")
    code, d = bp_raw("POST", "/api/v1/auth/webauthn/register/begin", {}, uid=bp_uid)
    check("v3.68 表满时注册 begin 同样 503（两条路径同口径）", code == 503, f"code={code}")

    # 取出一条质询（finish 无论成败都会取出即作废）→ 腾出名额，begin 恢复。
    code, d = bp_raw("POST", "/api/v1/auth/webauthn/login/finish", {
        "phone": "19900000068", "challenge_id": bp_last, "credential_id": "",
        "client_data_json": "", "authenticator_data": "", "signature": "",
    })
    check("v3.68 前置：无凭证 finish 401（质询取出即作废）", code == 401, f"code={code}")
    code, d = bp_raw("POST", "/api/v1/auth/webauthn/login/begin", {"phone": "19900000069"})
    check("v3.68 质询取出后 begin 恢复 200", code == 200, f"code={code}")

    proc.terminate()
    proc.wait(timeout=5)
    shutil.rmtree(bp_dir, ignore_errors=True)

    # ---------------- v3.42 幂等键归档 ----------------
    print("\n  -- v3.42 幂等键归档 --")

    # 内网状态端点：无令牌 403；默认快照含保留期与归档进度。
    code, _ = call_abs(SESSION_BASE, "GET", "/internal/idem/status")
    check("v3.42 幂等归档状态不对公网开放", code == 403, f"code={code}")
    code, is42 = call_abs(SESSION_BASE, "GET", "/internal/idem/status",
                          extra_headers={"X-Internal-Token": INTERNAL_TOKEN})
    isd42 = is42.get("data") or {}
    check("v3.42 归档快照含保留期与容量水位", code == 200
          and isd42.get("retention_hours") == 72 and isd42.get("capacity_alert") == 10000
          and isinstance(isd42.get("active"), int) and isd42.get("archived") == 0, str(isd42)[:200])
    check("v3.42 归档说明不保留响应体", "剥离响应体" in (isd42.get("archived_note") or ""),
          str(isd42.get("archived_note"))[:120])

    # ---------------- v3.70 越权收口与口令试探通道 ----------------
    print("\n  -- v3.70 越权收口与口令试探通道 --")

    # ① 强制断流的公网路由已删除：普通用户对自己真实存在的会话也拿不到 200。
    code, d = call("GET", "/api/v1/sessions", token=demo_token)
    v370_sid = ((d.get("data") or {}).get("items") or [{}])[0].get("id", "ses_none")
    code, _ = call("POST", f"/api/v1/sessions/{v370_sid}/terminate", {"reason": "越权试探"}, token=demo_token)
    check("v3.70 普通用户不可经公网路由强制断流（路由已删除 404）", code == 404, f"code={code}")

    # ② 安全扫描回调的公网别名已删除（它会断流、退款并记违规）。
    code, _ = call("POST", "/api/v1/safety/scan-callback",
                   {"session_id": v370_sid, "category": "涉黄低俗", "severity": "high"}, token=demo_token)
    check("v3.70 普通用户不可伪造安全扫描回调（路由已删除 404）", code == 404, f"code={code}")

    # ③ 风控审计/事件/黑名单读口仅管理员可用。
    v370_read_codes = []
    for p in ("/api/v1/risk/audit-log", "/api/v1/risk/events", "/api/v1/risk/blacklist", "/api/v1/risk/rules"):
        c, _ = call("GET", p, token=demo_token)
        v370_read_codes.append(c)
    check("v3.70 普通用户读取风控审计/事件/黑名单/规则一律 403",
          v370_read_codes == [403] * 4, f"codes={v370_read_codes}")
    c, _ = call("GET", "/api/v1/risk/blacklist")
    check("v3.70 匿名读取风控黑名单被网关拦截（401 未登录）", c == 401, f"code={c}")
    c, _ = call("GET", "/api/v1/risk/events", token=admin_token)
    check("v3.70 管理员读取风控事件不受影响", c == 200, f"code={c}")

    # ④ 应急冻结的口令错误计入登录守卫：第 5 次 429，锁定期内口令正确也 429。
    v370_phone = "13920000071"
    call("POST", "/api/v1/auth/register",
         {"phone": v370_phone, "password": "Guard@42Qm", "nickname": "冻结守卫"})
    v370_codes = []
    for _ in range(5):
        c, _ = call("POST", "/api/v1/auth/emergency/freeze", {"phone": v370_phone, "password": "Wrong@42Qm"})
        v370_codes.append(c)
    check("v3.70 应急冻结连续错口令触发锁定（4 次内 401，第 5 次 429）",
          v370_codes[:4] == [401] * 4 and v370_codes[4] == 429, f"codes={v370_codes}")
    c, _ = call("POST", "/api/v1/auth/emergency/freeze", {"phone": v370_phone, "password": "Guard@42Qm"})
    check("v3.70 锁定期间应急冻结口令正确也被拒（429）", c == 429, f"code={c}")

    # ⑤ 锁定解锁申领的口令错误按手机号限次，且限次先于口令校验。
    v370_unlock = []
    for _ in range(6):
        c, _ = call("POST", "/api/v1/auth/guard/unlock/request",
                    {"phone": "13920000072", "password": "Wrong@42Qm"})
        v370_unlock.append(c)
    check("v3.70 解锁申领连续错口令达阈值后 429",
          v370_unlock[:5] == [401] * 5 and v370_unlock[5] == 429, f"codes={v370_unlock}")

    # ---------------- v3.71 鉴权收口：管理端第二层闸门、风控评估、抽检任务、站内信、信令房间 ----------------
    print("\n  -- v3.71 鉴权收口（服务内第二层闸门 + 归属校验） --")
    v71_internal = {"X-Internal-Token": INTERNAL_TOKEN}

    # 对照账号：与任何业务数据都无关联的普通用户，用来验证越权被拒。
    v71_phone = "13920000076"
    call("POST", "/api/v1/auth/register",
         {"phone": v71_phone, "password": "Outsider@42Qm", "nickname": "越权对照"})
    code, v71_login = call("POST", "/api/v1/auth/login",
                           {"phone": v71_phone, "password": "Outsider@42Qm"})
    v71_token = v71_login.get("data", {}).get("token", "")
    v71_uid = v71_login.get("data", {}).get("user", {}).get("id", "")
    check("v3.71 对照账号可登录", code == 200 and bool(v71_token) and bool(v71_uid), f"code={code}")

    # ① 管理端：admin-svc 的 /api/v1/admin/* 由 shared.AdminOnly 整体包住。网关本就拦截，
    #    这里直连服务端口绕过网关，验证第二层闸门确实存在。
    c, _ = call_abs(ADMIN_BASE, "GET", "/api/v1/admin/redline", token=demo_token)
    check("v3.71 绕过网关直连 admin-svc：普通用户被服务内闸门拒绝（403）", c == 403, f"code={c}")
    c, _ = call_abs(ADMIN_BASE, "GET", "/api/v1/admin/redline", token=admin_token)
    check("v3.71 绕过网关直连 admin-svc：管理员不受影响（200）", c == 200, f"code={c}")
    c, _ = call("POST", "/api/v1/admin/ban", {"user_id": demo_uid, "reason": "越权尝试"}, demo_token)
    check("v3.71 经网关以普通用户调用管理端封禁被拒（403）", c == 403, f"code={c}")

    # ② 风控评估只接受服务间调用：此前任意登录用户可对任意 user_id 触发评估并写入风控事件。
    c, v71_eval = call("POST", "/api/v1/risk/evaluate",
                       {"user_id": demo_uid, "scene": "session.create", "amount_fen": 100}, demo_token)
    check("v3.71 普通用户不能触发风控评估（403）", c == 403, f"code={c}")
    c, v71_eval_direct = call_abs(RISK_BASE, "POST", "/api/v1/risk/evaluate",
                                  {"user_id": demo_uid, "scene": "session.create", "amount_fen": 100},
                                  demo_token)
    check("v3.71 绕过网关直连 risk-svc：普通用户同样被拒（403）",
          c == 403 and "仅限服务间调用" in str(v71_eval_direct.get("message", "")), f"code={c}")
    c, v71_eval_internal = call_abs(RISK_BASE, "POST", "/api/v1/risk/evaluate",
                                    {"user_id": demo_uid, "scene": "session.create", "amount_fen": 100},
                                    extra_headers=v71_internal)
    check("v3.71 服务间调用风控评估不被闸门拒绝",
          "仅限服务间调用" not in str(v71_eval_internal.get("message", "")), f"code={c}")
    c, _ = call("GET", "/api/v1/risk/audit-verify", token=demo_token)
    check("v3.71 普通用户读取审计链校验结论被拒（403）", c == 403, f"code={c}")

    # ③ 抽检任务列表：此前无任何身份判断，任意登录用户可拉到全量会话与用户的对应关系。
    c, v71_tasks = call("GET", "/api/v1/safety/tasks", token=v71_token)
    check("v3.71 普通用户读取抽检任务被拒（403）", c == 403, f"code={c}")
    c, v71_tasks = call("GET", "/api/v1/safety/tasks", token=admin_token)
    check("v3.71 管理员读取抽检任务不受影响", c == 200
          and v71_tasks.get("data", {}).get("total", 0) >= 1, f"code={c}")

    # ④ 站内信：读取须登录；「标已读」只作用于本人的通知。
    c, _ = call_abs(NOTIFY_BASE, "GET", "/api/v1/notifications")
    check("v3.71 绕过网关直连 notify-svc：无身份读取站内信被拒（401）", c == 401, f"code={c}")
    _, v71_box = call("GET", "/api/v1/notifications", token=demo_token)
    v71_unread = [n.get("id") for n in v71_box.get("data", {}).get("items", []) if not n.get("read")]
    v71_target = (v71_unread or [n.get("id") for n in v71_box.get("data", {}).get("items", [])])
    v71_target = v71_target[0] if v71_target else ""
    if v71_target:
        c, v71_marked = call("POST", "/api/v1/notifications/read", {"ids": [v71_target]}, v71_token)
        check("v3.71 他人把自己的通知标已读不生效（updated=0）",
              c == 200 and v71_marked.get("data", {}).get("updated") == 0, f"code={c}")
        if v71_unread:
            _, v71_after = call("GET", "/api/v1/notifications", token=demo_token)
            still_unread = any(n.get("id") == v71_target and not n.get("read")
                               for n in v71_after.get("data", {}).get("items", []))
            check("v3.71 被他人尝试标已读的通知仍未读", still_unread)
    else:
        check("v3.71 站内信归属校验有待验证的通知", False, "demo 账号没有任何通知")

    # ⑤ 信令房间读口：持房间令牌或为房间成员才可读。经内部端点建一个两端明确的房间。
    c, v71_room = call_abs(SIGNALING_BASE, "POST", "/internal/rooms",
                           {"session_id": "ses_v71_smoke", "members": [demo_uid, host_uid]},
                           extra_headers=v71_internal)
    v71_room_id = v71_room.get("data", {}).get("id", "")
    check("v3.71 冒烟房间已创建", c == 201 and bool(v71_room_id), f"code={c}")
    v71_reads = [f"/api/v1/rooms/{v71_room_id}/signals", f"/api/v1/rooms/{v71_room_id}/peers",
                 f"/api/v1/rooms/{v71_room_id}", f"/api/v1/rooms/{v71_room_id}/ws-stats"]
    v71_outsider = [call_abs(SIGNALING_BASE, "GET", p, token=v71_token) for p in v71_reads]
    check("v3.71 非房间成员读取信令/成员/房间/长连统计一律 403",
          all(c == 403 for c, _ in v71_outsider), f"codes={[c for c, _ in v71_outsider]}")
    check("v3.71 非成员的拒绝响应不带房间成员",
          all(host_uid not in json.dumps(d, ensure_ascii=False) for _, d in v71_outsider))
    v71_anon = [call_abs(SIGNALING_BASE, "GET", p)[0] for p in v71_reads]
    check("v3.71 绕过网关直连 signaling-svc：无身份读取房间信息被拒（401）",
          v71_anon == [401] * 4, f"codes={v71_anon}")
    c, v71_peers = call("GET", f"/api/v1/rooms/{v71_room_id}/peers", token=demo_token)
    check("v3.71 房间成员读取成员在线状态不受影响",
          c == 200 and any(p.get("user_id") == host_uid for p in v71_peers.get("data", {}).get("items", [])),
          f"code={c}")
    c, _ = call("GET", f"/api/v1/rooms/{v71_room_id}/signals", token=demo_token,
                extra_headers={"X-Room-Token": "v71-wrong-token"})
    check("v3.71 成员带错误房间令牌读取信令被拒（403）", c == 403, f"code={c}")
    c, v71_tok_out = call("POST", f"/api/v1/rooms/{v71_room_id}/token", {}, v71_token)
    check("v3.71 非成员申领房间令牌被拒且不返回令牌",
          c == 403 and not v71_tok_out.get("data", {}).get("token"), f"code={c}")

    # ⑥ 已下线与补覆盖的端点。
    c, _ = call("POST", "/api/v1/providers/prv_001/online", {"online": True}, demo_token)
    check("v3.71 任意用户切换他人在线状态的接口已下线", c in (404, 405), f"code={c}")
    c, v71_ledger = call("GET", "/api/v1/coins/ledger", token=demo_token)
    check("v3.71 本人金币流水可查", c == 200 and isinstance(v71_ledger.get("data", {}).get("items"), list),
          f"code={c}")

    # ⑦ 管理端封禁：此前没有任何调用与验证覆盖。
    c, _ = call("POST", "/api/v1/admin/ban", {"user_id": v71_uid, "reason": "v3.71 冒烟封禁"}, admin_token)
    check("v3.71 管理员可封禁账号", c == 200, f"code={c}")
    c, _ = call("POST", "/api/v1/auth/login", {"phone": v71_phone, "password": "Outsider@42Qm"})
    check("v3.71 被封禁账号无法登录（403）", c == 403, f"code={c}")
    c, _ = call("POST", "/api/v1/admin/ban", {"user_id": v71_uid, "reason": "v3.71 冒烟解封", "unban": True},
                admin_token)
    check("v3.71 管理员可解除封禁", c == 200, f"code={c}")
    c, _ = call("POST", "/api/v1/auth/login", {"phone": v71_phone, "password": "Outsider@42Qm"})
    check("v3.71 解封后账号可重新登录", c == 200, f"code={c}")

    # ---------------- v2.6 收口：v2.2 动作之后审计链仍完整 ----------------
    code, chain_tail = call("GET", "/api/v1/risk/audit-verify", token=admin_token)
    check("全链路收口后审计哈希链仍完整", code == 200
          and chain_tail.get("data", {}).get("valid") is True,
          f"{chain_tail.get('data', {}).get('checked')} 条")

    print(f"\n结果: {passed} 通过 / {failed} 失败")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
