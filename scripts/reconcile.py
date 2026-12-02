#!/usr/bin/env python3
"""资金对账（v3.25 自检 + v3.26 渠道核销）——可直接放进 cron 的退出码工具。

为什么要一个脚本而不是只做管理端页面：
    对账的价值在于「每天有人跑、跑完有人被叫醒」。看板需要人打开，
    而 cron 只需要一个退出码。因此这里把它做成：不一致 → 退出码 1 → 交给
    监控/webhook 告警；一致 → 0。页面是给人看的，脚本是给机器看的。

用法：
    # ① 本地自洽自检（订单↔流水 / 金币账户↔流水 / 券↔订单 / 充值↔入账）
    python3 scripts/reconcile.py
    python3 scripts/reconcile.py self --since 2026-11-16 --until 2026-11-16
    INTERNAL=1 python3 scripts/reconcile.py             # 直连 billing-svc 内部端点

    # ② 渠道对账（T+1 核销：拿持牌机构的对账单核本地账）
    python3 scripts/reconcile.py channel list
    python3 scripts/reconcile.py channel import stmt_20261116.csv --channel wechat_pay --date 2026-11-16
    python3 scripts/reconcile.py channel show rc_ab12cd34

CSV 约定：首行为表头，必须有 trade_no 与 amount_fen（也接受 amount_yuan，按元换算成分）。
其余列（status / paid_at 等）有就用，没有按 success 处理——但**缺表头就直接拒**，
因为「列名猜错导致金额全变 0」这种错只有在事后核账时才会被发现。

退出码：0 无差异；1 有差异；2 调用失败（拿不到结果本身也是事故）。
"""
import csv
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("BASE", "http://127.0.0.1:18080").rstrip("/")
BILLING_BASE = os.environ.get("BILLING_BASE", "http://127.0.0.1:18106").rstrip("/")
INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "liveplatform-internal-token")
ADMIN_PHONE = os.environ.get("SEED_ADMIN_PHONE", "13800000000")
ADMIN_PW = os.environ.get("SEED_ADMIN_PASSWORD", "Admin@12345")
USE_INTERNAL = os.environ.get("INTERNAL", "") not in ("", "0", "false")

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(url, method="GET", body=None, token=None, headers=None):
    data = None
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with OPENER.open(req, timeout=20) as resp:
            return resp.getcode(), json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return e.code, {"raw": raw}
    except urllib.error.URLError as e:
        # 连不上（服务没起 / 端口不对）也是退出码 2：不能当成「没有差异」。
        return 0, {"error": str(e)}


def admin_token():
    code, login = request(BASE + "/api/v1/auth/login", "POST", {"phone": ADMIN_PHONE, "password": ADMIN_PW})
    token = (login.get("data") or {}).get("token")
    if not token:
        print(f"登录失败：code={code} {str(login)[:200]}", file=sys.stderr)
        return None
    return token


def call(path, method="GET", body=None):
    """统一入口：默认走 BFF（需要 admin token），INTERNAL=1 时直连 billing-svc。"""
    if USE_INTERNAL:
        return request(BILLING_BASE + path, method, body, headers={"X-Internal-Token": INTERNAL_TOKEN})
    token = admin_token()
    if not token:
        return 0, {}
    return request(BASE + path, method, body, token=token)


def path_self():
    if USE_INTERNAL:
        return "/internal/reconcile", "/internal/reconcile"
    return "/api/v1/admin/reconcile", "/api/v1/admin/reconcile"


def which_channel_base():
    # v3.26 的三个渠道端点在 BFF 与内网是同一批路径段，只有前缀不同。
    if USE_INTERNAL:
        return "/internal/reconcile/channel"
    return "/api/v1/admin/reconcile/channel"


# --------------------------------------------------------------------------
# 自检
# --------------------------------------------------------------------------
def cmd_self(argv):
    strict = any(a == "--strict" or a.startswith("--strict=") for a in argv)
    sync = any(a == "--sync" or a.startswith("--sync=") for a in argv)
    query = ""
    since = flag_value(argv, "--since")
    until = flag_value(argv, "--until")
    parts = []
    if since:
        parts.append("since=" + since)
    if until:
        parts.append("until=" + until)
    if parts:
        query = "?" + "&".join(parts)

    # --sync：用 POST 端点重算并同步处置台账（幂等，重复跑只累加 seen_count）。
    # GET 保持纯读是写明的立场；写台账必须显式选择。
    if sync:
        if USE_INTERNAL:
            code, env = request(BILLING_BASE + "/internal/reconcile", "POST", {},
                                headers={"X-Internal-Token": INTERNAL_TOKEN})
        else:
            token = admin_token()
            if not token:
                return 2
            code, env = request(BASE + "/api/v1/admin/reconcile/sync", "POST", {}, token=token)
        if code != 200:
            print(f"对账同步失败：code={code} {str(env)[:300]}", file=sys.stderr)
            return 2
        data = env.get("data") or {}
        stats = data.get("sync") or {}
        print(f"台账同步：新建 {stats.get('created', 0)} / 更新 {stats.get('updated', 0)} / "
              f"复发重开 {stats.get('reopened', 0)} / 自动收口 {stats.get('resolved', 0)}"
              "（resolved_stale = 差异消失 ≠ 有人签字）")
        checked = data.get("checked") or {}
        print("对账范围：" + " ".join(f"{k}={v}" for k, v in checked.items()))
        return report_exit(data, strict)

    _, read_path = path_self()
    code, env = call(read_path + query)
    if code != 200:
        print(f"对账接口调用失败：code={code} {str(env)[:300]}", file=sys.stderr)
        return 2
    data = env.get("data") or {}
    checked = data.get("checked") or {}
    print("对账范围：" + " ".join(f"{k}={v}" for k, v in checked.items()))
    return report_exit(data, strict)


def report_exit(data, strict):
    """按 report 打印结论并给出退出码。issues → 1；advisory → 1 仅在 --strict。"""
    window = data.get("window") or {}
    if window.get("windowed"):
        print(f"分片：{window.get('since') or '-∞'} ~ {window.get('until') or '+∞'}"
              "（窗口模式不校验账户聚合：余额是全时点视图，按日切片必然对不上）")
    # 覆盖面如实展示：unreachable 时必须能看出来「这一块没查成」，
    # 否则「检查过」和「没查成」在报告里长得一样。
    cover = data.get("coverage") or {}
    if cover:
        mj = cover.get("money_jobs") or {}
        print("覆盖面：session_money_jobs=" + str(cover.get("session_money_jobs"))
              + (("（任务 " + str(mj.get("total", 0)) + "：pending " + str(mj.get("pending", 0))
                  + " / done " + str(mj.get("done", 0)) + " / dead " + str(mj.get("dead", 0)) + "）")
                 if mj else ""))
    if data.get("ok"):
        print("OK  不变量全部成立（订单↔流水 / 金币账户↔流水 / 券↔订单 / 充值↔入账）")
    else:
        print(f"FAIL  发现 {data.get('issue_count')} 处差异", file=sys.stderr)
        for issue in data.get("issues") or []:
            # 只打 code/ref/detail：对账输出要能直接贴进工单，且可定位到单号。
            print(f"  - [{issue.get('code')}] {issue.get('ref')}  {issue.get('detail')}", file=sys.stderr)
        if data.get("truncated"):
            print("  （差异数已达上限，仅显示前 200 条）", file=sys.stderr)
        return 1

    # 流程缺口（advisory）：账可能仍是平的，但该做的检查没做。
    # 默认只告警不失败（周末 / 节假日容忍）；--strict 时也算失败。
    advisories = data.get("advisories") or []
    if advisories:
        print(f"ADVISE  {len(advisories)} 处流程缺口（账本可能仍是平的，但检查没做）", file=sys.stderr)
        for a in advisories:
            print(f"  - [{a.get('code')}] {a.get('ref')}  {a.get('detail')}", file=sys.stderr)
        if strict:
            print("  --strict：流程缺口按失败处理", file=sys.stderr)
            return 1
    return 0


# --------------------------------------------------------------------------
# 渠道对账（T+1）
# --------------------------------------------------------------------------
def cmd_channel_list(argv):
    code, env = call(which_channel_base())
    if code != 200:
        print(f"渠道批次列表读取失败：code={code} {str(env)[:300]}", file=sys.stderr)
        return 2
    items = (env.get("data") or {}).get("items") or []
    if not items:
        print("暂无渠道对账批次（还没有导入过对账单）")
        return 0
    print(f"{'批次':<20}{'渠道':<14}{'日期':<12}{'条数':>5}{'一致':>5}{'本地缺':>7}"
          f"{'渠道缺':>7}{'长短款':>7}{'状态':>5}{'差额(分)':>10}")
    worst = 0
    for it in items:
        bad = (it.get("missing_in_channel", 0) + it.get("missing_local", 0)
               + it.get("amount_mismatch", 0) + it.get("status_mismatch", 0))
        print(f"{it.get('id',''):<20}{it.get('channel',''):<14}{it.get('date',''):<12}"
              f"{it.get('entries',0):>5}{it.get('matched',0):>5}{it.get('missing_local',0):>7}"
              f"{it.get('missing_in_channel',0):>7}{it.get('amount_mismatch',0):>7}"
              f"{it.get('status_mismatch',0):>5}{it.get('diff_fen',0):>10}")
        worst = max(worst, bad)
    # 列表只反映历史：最新一批有差异就返回 1，让 cron 也能盯「昨天的对账还没平」。
    return 1 if worst else 0


def cmd_channel_import(argv):
    if not argv:
        print("用法：channel import <csv> --channel wechat_pay --date YYYY-MM-DD", file=sys.stderr)
        return 2
    path = argv[0]
    channel = flag_value(argv, "--channel")
    date = flag_value(argv, "--date")
    if not channel or not date:
        print("必须显式给出 --channel 与 --date：对账单不能匿名入账，否则无法追溯", file=sys.stderr)
        return 2
    try:
        entries = read_statement(path)
    except ValueError as e:
        print(f"对账单解析失败：{e}", file=sys.stderr)
        return 2
    if not entries:
        print("对账单没有数据行（只有表头或空文件），拒绝导入", file=sys.stderr)
        return 2

    code, env = call(which_channel_base(), "POST",
                     {"channel": channel, "date": date, "entries": entries})
    if code not in (200, 201):
        print(f"导入失败：code={code} {str(env)[:300]}", file=sys.stderr)
        return 2
    data = env.get("data") or {}
    batch = data.get("batch") or {}
    print(("新建批次 " if data.get("created") else "命中既有批次（同一份文件已对过） ") + str(batch.get("id")))
    print(f"渠道={batch.get('channel')} 日期={batch.get('date')} 条数={batch.get('entries')} "
          f"本地合计={batch.get('local_fen')} 渠道合计={batch.get('channel_fen')} "
          f"差额={batch.get('diff_fen')} 分")
    bad = (batch.get("missing_in_channel", 0) + batch.get("missing_local", 0)
           + batch.get("amount_mismatch", 0) + batch.get("status_mismatch", 0))
    if not bad:
        print(f"OK  {batch.get('matched')} 笔全部一致")
        return 0
    print(f"FAIL  {bad} 笔存在差异（一致 {batch.get('matched')} 笔）", file=sys.stderr)
    for issue in batch.get("issues") or []:
        print(f"  - [{issue.get('code')}] trade_no={issue.get('trade_no')} "
              f"order={issue.get('order_id','-')} 本地={issue.get('local_fen',0)} "
              f"渠道={issue.get('channel_fen',0)}  {issue.get('detail')}", file=sys.stderr)
    if batch.get("truncated"):
        print("  （明细已达上限，完整结论请用 channel show 查看）", file=sys.stderr)
    print("  处置：missing_local 需人工补单或退款；missing_in_channel 需核查是否伪造/漏导；"
          "长短款走冲正，不要直接改账。", file=sys.stderr)
    return 1


def cmd_channel_show(argv):
    if not argv:
        print("用法：channel show <批次号>", file=sys.stderr)
        return 2
    code, env = call(which_channel_base() + "/" + argv[0])
    if code != 200:
        print(f"批次读取失败：code={code} {str(env)[:300]}", file=sys.stderr)
        return 2
    b = (env.get("data") or {}).get("batch") or {}
    print(f"批次 {b.get('id')}  {b.get('channel')}  {b.get('date')}  {b.get('created_at')}")
    print(f"条数={b.get('entries')} 一致={b.get('matched')} 本地缺单={b.get('missing_local')} "
          f"渠道缺单={b.get('missing_in_channel')} 长短款={b.get('amount_mismatch')} "
          f"状态不符={b.get('status_mismatch')}")
    print(f"本地合计={b.get('local_fen')} 分  渠道合计={b.get('channel_fen')} 分  差额={b.get('diff_fen')} 分")
    issues = b.get("issues") or []
    if not issues:
        print("无差异明细")
        return 0
    for issue in issues:
        print(f"  - [{issue.get('code')}] trade_no={issue.get('trade_no')} "
              f"order={issue.get('order_id','-')}  {issue.get('detail')}")
    return 1


def read_statement(path):
    """读 CSV 对账单。列名必须能被认出来——认不出就报错，不猜。"""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        fields = [c.strip() for c in (reader.fieldnames or [])]
        if "trade_no" not in fields:
            raise ValueError("表头缺少 trade_no 列（当前列为：" + ", ".join(fields or ["<空>"]) + "）")
        if "amount_fen" not in fields and "amount_yuan" not in fields:
            raise ValueError("表头缺少 amount_fen 或 amount_yuan 列（当前列为：" + ", ".join(fields) + "）")
        rows = []
        for i, raw in enumerate(reader, start=2):
            row = {(k or "").strip(): (v or "").strip() for k, v in raw.items()}
            trade = row.get("trade_no", "")
            if not trade:
                raise ValueError(f"第 {i} 行缺少 trade_no")
            if "amount_fen" in row and row["amount_fen"] != "":
                try:
                    fen = int(row["amount_fen"])
                except ValueError:
                    raise ValueError(f"第 {i} 行 amount_fen 不是整数：{row['amount_fen']}")
            elif "amount_yuan" in row and row["amount_yuan"] != "":
                try:
                    fen = int(round(float(row["amount_yuan"]) * 100))
                except ValueError:
                    raise ValueError(f"第 {i} 行 amount_yuan 不是数字：{row['amount_yuan']}")
            else:
                raise ValueError(f"第 {i} 行缺少金额（amount_fen / amount_yuan 都为空）")
            entry = {"trade_no": trade, "amount_fen": fen,
                     "status": row.get("status", "") or "success"}
            if row.get("paid_at"):
                entry["paid_at"] = row["paid_at"]
            rows.append(entry)
        return rows


def flag_value(argv, name):
    """取 --flag value 形式的值；没有就返回空串。"""
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a[len(name) + 1:]
    return ""


def main(argv):
    if not argv:
        return cmd_self([])
    head = argv[0]
    if head == "self":
        return cmd_self(argv[1:])
    if head == "channel":
        if len(argv) < 2:
            print("用法：channel list | channel import <csv> --channel X --date YYYY-MM-DD | channel show <id>",
                  file=sys.stderr)
            return 2
        sub = argv[1]
        if sub == "list":
            return cmd_channel_list(argv[2:])
        if sub == "import":
            return cmd_channel_import(argv[2:])
        if sub == "show":
            return cmd_channel_show(argv[2:])
        print(f"未知子命令：channel {sub}", file=sys.stderr)
        return 2
    if head in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    print(f"未知子命令：{head}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
