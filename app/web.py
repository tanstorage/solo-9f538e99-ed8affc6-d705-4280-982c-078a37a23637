"""FastAPI operations UI: publish full zone versions, view the current
version, and issue real DNS queries against the running UDP server."""

import html
import json
import sys
import urllib.parse

import dnslib
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .deps import runtime
from .challenges import (
    ChallengeInputError,
    load_view,
    normalize_challenge_name,
    normalize_order_id,
    normalize_value,
)
from .store import ChallengeError, ChallengeNameConflict
from .zone import Snapshot, ZoneError, flatten_records, fqdn, parse_zone_text

app = FastAPI(title="svc.test. zone publisher", docs_url=None, redoc_url=None)

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
 body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 960px; color: #222; }}
 h1 {{ font-size: 1.4rem; }} h2 {{ font-size: 1.1rem; margin-top: 2rem; }}
 table {{ border-collapse: collapse; }} td, th {{ border: 1px solid #ccc; padding: 4px 10px; }}
 textarea {{ width: 100%; font-family: ui-monospace, monospace; }}
 input[type=text] {{ width: 24rem; }}
 .ok {{ background: #e6f7e6; border: 1px solid #8c8; padding: .6rem; }}
 .err {{ background: #fde8e8; border: 1px solid #c88; padding: .6rem; white-space: pre-wrap; }}
 .muted {{ color: #777; font-size: .9rem; }}
 code {{ background: #f2f2f2; padding: 0 4px; }}
</style></head><body>
<h1>svc.test. 区域发布 <span class="muted">zone publisher</span></h1>
{body}
</body></html>"""


def esc(s):
    return html.escape(str(s), quote=True)


def page(body, title="svc.test. zone publisher", status_code=200):
    return HTMLResponse(PAGE.format(title=esc(title), body=body), status_code=status_code)


def current_snapshot():
    return runtime.holder.get()


def versions_table():
    rows = []
    for v in runtime.store.list_versions():
        mark = " ✅ current" if v["current"] else ""
        rows.append(
            f"<tr><td>{v['id']}</td><td>{esc(v['created_at'])}</td>"
            f"<td>{v['records']}</td><td>{esc(v['note'])}{mark}</td></tr>"
        )
    if not rows:
        return "<p class='muted'>尚未发布任何版本。</p>"
    return ("<table><tr><th>版本</th><th>发布时间 (UTC)</th><th>记录数</th><th>备注</th></tr>"
            + "".join(rows) + "</table>")


def records_table(snap):
    if snap is None:
        return "<p class='muted'>当前没有已发布版本。</p>"
    rows = []
    for name in sorted(snap.records):
        rec = snap.records[name]
        for ip in rec["A"]:
            rows.append(f"<tr><td>{esc(name)}</td><td>A</td><td>{esc(ip)}</td><td>{rec['ttl']}</td></tr>")
        if rec["CNAME"]:
            rows.append(
                f"<tr><td>{esc(name)}</td><td>CNAME</td><td>{esc(rec['CNAME'])}</td><td>{rec['ttl']}</td></tr>"
            )
    body = "".join(rows) or "<tr><td colspan=4 class='muted'>(空区域)</td></tr>"
    return ("<table><tr><th>名称</th><th>类型</th><th>值</th><th>TTL</th></tr>" + body + "</table>")


def challenges_table():
    active = runtime.challenges.get().active()
    if not active:
        return "<p class='muted'>当前没有活动的 ACME 订单。</p>"
    rows = []
    for c in active:
        check_url = "/challenges/check?order_id=" + urllib.parse.quote(c["order_id"])
        rows.append(
            f"<tr><td><code>{esc(c['order_id'])}</code></td><td>{esc(c['name'])}</td>"
            f"<td><code>{esc(c['value'])}</code></td><td>{esc(c['created_at'])}</td>"
            f"<td><a href='{check_url}'>查真实应答</a></td></tr>"
        )
    return ("<table><tr><th>订单号</th><th>验证名</th><th>TXT 值</th><th>登记时间 (UTC)</th>"
            "<th>核对</th></tr>" + "".join(rows) + "</table>")


def challenge_section(msg="", err=""):
    banner = ""
    if msg:
        banner += f"<div class='ok'>{esc(msg)}</div>"
    if err:
        banner += f"<div class='err'>{esc(err)}</div>"
    return f"""
{banner}
<h2>ACME DNS-01 挑战（按订单号登记 / 清理）</h2>
<p class="muted">为 <code>svc.test</code> 或 <code>*.svc.test</code> 申请证书时，验证名都是
<code>_acme-challenge.svc.test.</code>；可填证书域名或验证名本身。应答包含所有活动订单的
TXT 值，同值只返回一条，最后一笔引用它的订单清理后才移除。整版发布不会清除活动挑战。</p>
{challenges_table()}
<form method="post" action="/challenges/register">
  <p>订单号 <input type="text" name="order_id" required>
     域名 <input type="text" name="domain" placeholder="svc.test 或 *.svc.test" required>
     TXT 值 <input type="text" name="value" required></p>
  <button type="submit">登记 TXT</button>
</form>
<form method="post" action="/challenges/delete">
  <p>按订单号清理 <input type="text" name="order_id" required>
  <button type="submit">清理</button></p>
</form>
<form method="get" action="/challenges/check">
  <p>核对真实应答（域名或订单号） <input type="text" name="domain" placeholder="svc.test">
  <input type="text" name="order_id" placeholder="订单号（可选）">
  <button type="submit">发起真实 TXT 查询</button></p>
</form>
"""


def index_body(msg="", err=""):
    snap = current_snapshot()
    banner = ""
    if msg:
        banner += f"<div class='ok'>{esc(msg)}</div>"
    if err:
        banner += f"<div class='err'>{esc(err)}</div>"
    if snap is None:
        version_info = "<p><b>当前版本:</b> 无（DNS 对区域内查询返回 SERVFAIL）</p>"
        prefill = "web A 10.0.0.1 60\napp CNAME web\n"
    else:
        version_info = (
            f"<p><b>当前版本:</b> v{snap.version_id} "
            f"<span class='muted'>发布于 {esc(snap.created_at)}</span></p>"
        )
        prefill = snap.zone_text()
    return f"""
{banner}
<h2>当前版本记录</h2>
{version_info}
{records_table(snap)}

<h2>发起真实查询（UDP → 本机权威 DNS）</h2>
<form method="get" action="/query">
  <input type="text" name="name" placeholder="web 或 web.svc.test." required>
  <select name="qtype">
    <option>A</option><option>CNAME</option><option>ANY</option><option>TXT</option>
  </select>
  <button type="submit">查询</button>
</form>

<h2>发布新版（整版提交，校验/写入任一失败则整版拒绝）</h2>
<form method="post" action="/publish">
  <p class="muted">每行一条：<code>名称 A|CNAME 值 [TTL]</code>，# 为注释。
  CNAME 只能指向本区域内已定义的名称，循环或悬空将整版拒绝。</p>
  <textarea name="zone_text" rows="12">{esc(prefill)}</textarea>
  <p><input type="text" name="note" placeholder="备注（可选）"></p>
  <button type="submit">校验并发布</button>
</form>

<h2>版本历史</h2>
{versions_table()}
{challenge_section()}
"""


@app.get("/", response_class=HTMLResponse)
def index(msg: str = ""):
    return page(index_body(msg=msg))


@app.post("/publish", response_class=HTMLResponse)
def publish(zone_text: str = Form(...), note: str = Form("")):
    # 1) validate the whole candidate version; reject entirely on any problem
    try:
        parsed = parse_zone_text(zone_text)
    except ZoneError as exc:
        body = ("<div class='err'>校验失败，整版已拒绝，当前版本不受影响：\n"
                + esc("\n".join(exc.errors)) + "</div>"
                + "<p><a href='/'>返回</a></p>")
        return page(body, title="校验失败", status_code=400)

    rows = flatten_records(parsed)
    # 2) single atomic transaction; on write failure the old version stays current.
    #    The challenge/CNAME cross-check runs inside that same transaction.
    with runtime.publish_lock:
        try:
            vid, created = runtime.store.publish(rows, note=note.strip())
        except ChallengeNameConflict as exc:
            body = ("<div class='err'>校验失败，整版已拒绝，当前版本不受影响：\n"
                    + esc("\n".join(
                        f"{name}: 存在活动 ACME 挑战，不能发布该名称的 CNAME" for name in exc.names
                    ))
                    + "</div><p><a href='/'>返回</a></p>")
            return page(body, title="校验失败", status_code=400)
        except ChallengeError as exc:
            body = (f"<div class='err'>校验失败，整版已拒绝：{esc(exc)}</div>"
                    "<p><a href='/'>返回</a></p>")
            return page(body, title="校验失败", status_code=400)
        except Exception as exc:  # sqlite3.Error or IO failure
            print(f"publish write failed: {exc!r}", file=sys.stderr)
            body = (f"<div class='err'>写入失败（{esc(type(exc).__name__)}: {esc(exc)}），\n"
                    "整版未提交，当前版本继续生效。</div>"
                    "<p><a href='/'>返回</a></p>")
            return page(body, title="写入失败", status_code=500)
        # 3) commit succeeded: swap the in-memory snapshot for new queries
        runtime.holder.set(Snapshot(vid, created, parsed))
    return RedirectResponse(url=f"/?msg=已发布版本+v{vid}", status_code=303)


def _challenge_error_page(err, status_code=400):
    return page(f"<div class='err'>{esc(err)}</div><p><a href='/'>返回</a></p>",
                title="操作失败", status_code=status_code)


async def _form_fields(request):
    """Read query params plus a form or JSON body, tolerating naming variants.

    Handles application/x-www-form-urlencoded, multipart, and JSON bodies (or
    JSON even without a JSON content-type), so the same endpoint works from the
    web form, curl, and API clients.
    """
    fields = {}
    for key, val in request.query_params.items():
        fields.setdefault(key, val)
    data = None
    ctype = request.headers.get("content-type", "")
    try:
        if "application/json" in ctype:
            data = await request.json()
        elif "form" in ctype or "urlencoded" in ctype:
            data = dict(await request.form())
        else:
            body = await request.body()
            if body:
                try:
                    data = json.loads(body)
                except ValueError:
                    data = None
    except Exception:
        data = None
    if isinstance(data, dict):
        for key, val in data.items():
            if val is not None:
                fields[key] = str(val)
    return fields


def _pick(fields, *names):
    for name in names:
        if fields.get(name) not in (None, ""):
            return fields[name]
    return ""


def _wants_json(request):
    if request.url.path.endswith(".json") or request.url.path.startswith("/api/"):
        return True
    return "application/json" in request.headers.get("accept", "")


ORDER_KEYS = ("order_id", "orderId", "order-id", "order", "id", "order_number")
DOMAIN_KEYS = ("domain", "name", "domain_name", "challenge", "fqdn", "identifier",
               "validation_name", "hostname")
VALUE_KEYS = ("value", "txt", "txt_value", "challenge_value", "record", "content")


def _live_txt_answer(name):
    """Issue a real UDP TXT query; returns (rcode, [values])."""
    pkt = dnslib.DNSRecord.question(name, "TXT").send(
        runtime.dns_query_host, runtime.dns_query_port, timeout=3
    )
    resp = dnslib.DNSRecord.parse(pkt)
    values = [
        b"".join(rr.rdata.data).decode(errors="replace")
        for rr in resp.rr
        if dnslib.QTYPE[rr.rtype] == "TXT"
    ]
    return dnslib.RCODE[resp.header.rcode], values


def _register_challenge(order, challenge_name, txt_value):
    """Run one registration. Returns (created, error, http_status).

    error is None on success; http_status is 0 on success.
    """
    with runtime.challenge_lock:
        try:
            created = runtime.store.register_challenge(order, challenge_name, txt_value)
        except ChallengeNameConflict:
            return False, (f"登记被拒绝：{challenge_name} 已是 CNAME，"
                           "不能再承载 TXT 挑战值。"), 400
        except ChallengeError as exc:
            return False, f"登记被拒绝：{exc}", 400
        except Exception as exc:  # write failure: keep serving what we have
            print(f"challenge register write failed: {exc!r}", file=sys.stderr)
            return False, (f"写入失败（{type(exc).__name__}: {exc}），"
                           "登记未提交，DNS 应答保持当前已提交状态。"), 500
        # commit succeeded: swap the view so the next query sees it immediately
        runtime.challenges.set(load_view(runtime.store))
    return True, None, 0


def _delete_challenge(order):
    """Run one cleanup. Returns (row_or_None, was_active, error, http_status)."""
    with runtime.challenge_lock:
        try:
            removed, was_active = runtime.store.delete_challenge(order)
        except Exception as exc:
            print(f"challenge delete write failed: {exc!r}", file=sys.stderr)
            return None, False, (f"写入失败（{type(exc).__name__}: {exc}），"
                                 "清理未提交，DNS 应答保持当前已提交状态。"), 500
        if removed is None:
            return None, False, f"清理被拒绝：订单 {order} 未登记。", 404
        runtime.challenges.set(load_view(runtime.store))
    return removed, was_active, None, 0


def _register_from_fields(fields):
    """Parse, validate and apply a registration from a field dict."""
    try:
        order = normalize_order_id(_pick(fields, *ORDER_KEYS))
        challenge_name = normalize_challenge_name(_pick(fields, *DOMAIN_KEYS))
        txt_value = normalize_value(_pick(fields, *VALUE_KEYS))
    except ChallengeInputError as exc:
        return {"ok": False, "error": f"登记参数无效：{exc}"}, 400
    created, err, status = _register_challenge(order, challenge_name, txt_value)
    if err:
        return {"ok": False, "error": err, "name": challenge_name}, status
    return {"ok": True, "created": created, "order_id": order,
            "name": challenge_name, "value": txt_value}, 200


def _delete_from_fields(fields):
    try:
        order = normalize_order_id(_pick(fields, *ORDER_KEYS))
    except ChallengeInputError as exc:
        return {"ok": False, "error": f"清理参数无效：{exc}"}, 400
    removed, was_active, err, status = _delete_challenge(order)
    if err:
        return {"ok": False, "error": err}, status
    return {"ok": True, "deleted": was_active, "order_id": order,
            "name": removed["name"], "value": removed["value"]}, 200


@app.post("/challenges/register", response_class=HTMLResponse)
async def register_challenge(request: Request):
    if _wants_json(request):
        body, status = _register_from_fields(await _form_fields(request))
        return JSONResponse(body, status_code=status)
    fields = await _form_fields(request)
    body, status = _register_from_fields(fields)
    if not body["ok"]:
        if status == 500:
            return page(f"<div class='err'>{esc(body['error'])}</div>"
                        "<p><a href='/'>返回</a></p>", title="写入失败", status_code=500)
        return _challenge_error_page(body["error"], status_code=status)
    verb = "已登记" if body["created"] else "已确认（同号同值重试）"
    return RedirectResponse(
        url="/?msg=" + urllib.parse.quote(f"{verb} 订单 {body['order_id']}"), status_code=303
    )


@app.post("/api/challenges/register")
async def register_challenge_api(request: Request):
    body, status = _register_from_fields(await _form_fields(request))
    return JSONResponse(body, status_code=status)


@app.post("/challenges/delete", response_class=HTMLResponse)
async def delete_challenge(request: Request):
    if _wants_json(request):
        body, status = _delete_from_fields(await _form_fields(request))
        return JSONResponse(body, status_code=status)
    fields = await _form_fields(request)
    body, status = _delete_from_fields(fields)
    if not body["ok"]:
        if status == 500:
            return page(f"<div class='err'>{esc(body['error'])}</div>"
                        "<p><a href='/'>返回</a></p>", title="写入失败", status_code=500)
        return _challenge_error_page(body["error"], status_code=status)
    verb = "已清理" if body["deleted"] else "订单此前已清理"
    return RedirectResponse(
        url="/?msg=" + urllib.parse.quote(f"{verb} 订单 {body['order_id']}"), status_code=303
    )


@app.post("/challenges/cleanup", response_class=HTMLResponse)
async def cleanup_challenge(request: Request):
    return await delete_challenge(request)


@app.post("/api/challenges/delete")
async def delete_challenge_api(request: Request):
    body, status = _delete_from_fields(await _form_fields(request))
    return JSONResponse(body, status_code=status)


@app.post("/api/challenges")
async def challenges_post(request: Request):
    body, status = _register_from_fields(await _form_fields(request))
    return JSONResponse(body, status_code=status)


@app.delete("/api/challenges/{order_id}")
def challenges_delete(order_id: str):
    removed, was_active, err, status = _delete_challenge(order_id.strip())
    if err:
        return JSONResponse({"ok": False, "error": err}, status_code=status)
    return {"ok": True, "deleted": was_active, "order_id": order_id.strip(),
            "name": removed["name"], "value": removed["value"]}


@app.get("/api/challenges")
def api_challenges():
    return runtime.challenges.get().active()


@app.get("/api/challenges/active")
def api_challenges_active():
    return runtime.challenges.get().active()


@app.get("/api/challenges/check")
def api_challenges_check(domain: str = "", order_id: str = "", name: str = ""):
    """Real UDP TXT query + per-order presence check, as JSON."""
    try:
        if order_id:
            row = runtime.challenges.get().order(normalize_order_id(order_id))
            if row is None:
                return JSONResponse({"ok": False, "error": "unknown or cleaned order"},
                                    status_code=404)
            qname = row["name"]
        else:
            qname = normalize_challenge_name(domain or name)
    except ChallengeInputError as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    try:
        rcode, values = _live_txt_answer(qname)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": f"query failed: {exc}"}, status_code=502)
    orders = [o for o in runtime.challenges.get().active() if o["name"] == qname]
    return {
        "ok": True,
        "name": qname,
        "rcode": rcode,
        "answer": values,
        "orders": [
            {"order_id": o["order_id"], "value": o["value"],
             "in_answer": o["value"] in values}
            for o in orders
        ],
    }


def _challenge_check_page(domain, order_id):
    if order_id:
        row = runtime.challenges.get().order(order_id)
        if row is None:
            return page(f"<div class='err'>未知或已清理的订单：{esc(order_id)}</div>"
                        "<p><a href='/'>返回</a></p>", status_code=404)
        name = row["name"]
    else:
        try:
            name = normalize_challenge_name(domain)
        except ChallengeInputError as exc:
            return page(f"<div class='err'>查询参数无效：{esc(exc)}</div>"
                        "<p><a href='/'>返回</a></p>", status_code=400)
    try:
        rcode, values = _live_txt_answer(name)
    except Exception as exc:
        return page(f"<div class='err'>查询失败: {esc(exc)}</div><p><a href='/'>返回</a></p>",
                    status_code=502)
    orders = [o for o in runtime.challenges.get().active() if o["name"] == name]
    rows = []
    for o in orders:
        present = o["value"] in values
        rows.append(
            f"<tr><td><code>{esc(o['order_id'])}</code></td>"
            f"<td><code>{esc(o['value'])}</code></td>"
            f"<td>{'✅ 已在应答中' if present else '❌ 不在应答中'}</td></tr>"
        )
    table = ("<table><tr><th>订单号</th><th>TXT 值</th><th>真实应答</th></tr>"
             + ("".join(rows) or "<tr><td colspan=3 class='muted'>该名称没有活动订单</td></tr>")
             + "</table>")
    raw = "\n".join(f"{name} TXT \"{v}\"" for v in values) or ";; (no TXT records)"
    body = (f"<h2>真实 UDP TXT 查询 {esc(name)}</h2>"
            f"<p>rcode: <b>{esc(rcode)}</b></p>{table}"
            f"<h3>应答原文</h3><pre>{esc(raw)}</pre>"
            "<p><a href='/'>返回</a></p>")
    return page(body, title=f"challenge check {name}")


@app.get("/challenges/check", response_class=HTMLResponse)
def challenge_check(domain: str = "", order_id: str = ""):
    return _challenge_check_page(domain, order_id)


@app.get("/api/challenges/{order_id}")
def api_challenge_get(order_id: str):
    row = runtime.challenges.get().order(order_id.strip())
    if row is None:
        return JSONResponse({"ok": False, "error": "unknown or cleaned order"},
                            status_code=404)
    return {"ok": True, "order_id": row["order_id"], "name": row["name"],
            "value": row["value"], "state": "active"}


@app.get("/query", response_class=HTMLResponse)
def query(name: str = "", qtype: str = "A"):
    qtype = qtype.upper()
    if qtype not in ("A", "CNAME", "ANY", "TXT"):
        return page("<div class='err'>仅支持 A / CNAME / ANY / TXT 查询</div><p><a href='/'>返回</a></p>",
                    status_code=400)
    try:
        qname = fqdn(name)
    except ValueError:
        qname = name.strip().lower().rstrip(".") + "."  # let the server REFUSE it
    try:
        pkt = dnslib.DNSRecord.question(qname, qtype).send(
            runtime.dns_query_host, runtime.dns_query_port, timeout=3
        )
        resp = dnslib.DNSRecord.parse(pkt)
    except Exception as exc:
        body = f"<div class='err'>查询失败: {esc(exc)}</div><p><a href='/'>返回</a></p>"
        return page(body, title="查询失败", status_code=502)

    rcode = dnslib.RCODE[resp.header.rcode]
    lines = [f";; ->>HEADER<<- rcode: {rcode}, aa: {resp.header.aa}"]
    for rr in resp.rr:
        lines.append(f"{rr.rname} {rr.ttl} IN {dnslib.QTYPE[rr.rtype]} {rr.rdata}")
    if not resp.rr:
        lines.append(";; (no answer records)")
    body = (f"<h2>查询 {esc(qname)} {qtype}</h2><pre>{esc(chr(10).join(lines))}</pre>"
            "<p><a href='/'>返回</a></p>")
    return page(body, title=f"query {qname}")


@app.get("/api/current")
def api_current():
    snap = current_snapshot()
    if snap is None:
        return {"version": None, "records": []}
    records = []
    for name in sorted(snap.records):
        rec = snap.records[name]
        for ip in rec["A"]:
            records.append({"name": name, "type": "A", "value": ip, "ttl": rec["ttl"]})
        if rec["CNAME"]:
            records.append({"name": name, "type": "CNAME", "value": rec["CNAME"], "ttl": rec["ttl"]})
    return {"version": snap.version_id, "created_at": snap.created_at, "records": records}


@app.get("/api/versions")
def api_versions():
    return runtime.store.list_versions()
