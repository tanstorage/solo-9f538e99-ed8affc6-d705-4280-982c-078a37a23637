# svc.test. 区域发布系统

面向运维的内网 `svc.test.` 区域发布平台：FastAPI 操作网页 + dnslib UDP 权威 DNS + SQLite 版本存储。
网页整版提交 A/CNAME 记录、查看当前版本、发起真实 UDP 查询；发布原子生效，查询永不被发布打断。
另支持按 ACME 订单号登记/清理 DNS-01 TXT 挑战，同一验证名可同时承载多笔订单。

## 快速开始

```bash
docker compose up --build
# 网页:  http://localhost:8000
# DNS:   dig @127.0.0.1 -p 5353 app.svc.test. A
```

单容器同时运行网页（8000/tcp）与权威 DNS（5353/udp），SQLite 落在命名卷 `zone-data` 里，重启不丢版本。

本地直跑（Python 3.11+）：

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
ZONE_DB=data/zone.db DNS_BIND=127.0.0.1 DNS_PORT=5353 WEB_PORT=8000 .venv/bin/python -m app.main
```

## 区域文本格式

每行一条记录，`#` 起为注释，名称可写相对名或 FQDN：

```
web A 10.0.0.10 60
web A 10.0.0.11 60        # 同名多 A 轮询
api CNAME web             # 别名只能指向本区域已定义的名称
app CNAME api             # 允许多级链，必须终结于 A 记录
```

每次提交即一个**完整新版本**（不是增量）。规则：

- CNAME 目标必须是本版本内已定义的 `svc.test.` 区域内名称；悬空、循环（含自环）、指向区域外，整版拒绝；
- 同一名称不能同时有 A 与 CNAME；A 值必须是合法 IPv4；
- 校验或写入任一失败，整版不生效，当前版本继续服务。

## 一致性与原子性设计

- **整版原子发布**：版本行 + 全部记录行 + `current_version` 指针在同一个 SQLite 事务
  （`BEGIN IMMEDIATE … COMMIT`）中落库；任何写入失败整体回滚，库中不会留下半版，
  重启后按指针恢复的只会是完整版本。
- **发布期间照常解析**：DNS 线程只读内存中的不可变 `Snapshot`；发布提交成功后一次性
  原子换引用，查询不等待、不阻塞。
- **单次查询同一版本**：每个查询在开始时捕获一次快照引用，整条 CNAME 链与最终 A
  地址都来自这同一个版本，绝不跨版本拼接。
- **重启恢复**：启动时从 SQLite 读取 `current_version` 指向的版本重建快照；另有每
  2 秒（`REFRESH_INTERVAL`）的对账线程兜底，DB 指针与内存快照不一致时以库为准。
- **挑战视图同样原子换引用**：活动订单的不可变视图在登记/清理事务提交后整体替换；每笔
  查询只捕获一次视图，写入失败时内存视图不变，重启时从 `challenges` 表重建。

## 网页与 API

| 入口 | 说明 |
| --- | --- |
| `GET /` | 当前版本记录、发布表单（预填当前版）、查询表单、版本历史、ACME 挑战区 |
| `POST /publish` | 表单 `zone_text` + `note`；校验失败 400、写入失败 500、成功 303 |
| `GET /query?name=&qtype=` | 网页发起真实 UDP 查询（A/CNAME/ANY/TXT） |
| `POST /challenges/register` | 表单/JSON 字段 `order_id`、`domain`（或 `name`）、`value`；成功 303（JSON 请求 200） |
| `POST /challenges/delete`（别名 `/challenges/cleanup`） | 按 `order_id` 清理；成功 303 |
| `POST /api/challenges/register` / `/api/challenges/delete` | JSON 版登记/清理，返回 `{"ok": ...}` 与 4xx/5xx 状态码 |
| `GET/DELETE /api/challenges/{order_id}` | 查询单个活动订单 / 按路径清理订单 |
| `GET /challenges/check?domain=|order_id=` | 网页发起真实 UDP TXT 查询，逐单显示值是否在应答中 |
| `GET /api/challenges/check?domain=|order_id=` | 同上，JSON：`answer` 为真实应答值，`orders[].in_answer` 为逐单核对 |
| `GET /api/challenges` | 当前活动订单 JSON |
| `GET /api/current` | 当前版本 JSON |
| `GET /api/versions` | 版本历史 JSON |

`domain` 可填证书域名（`svc.test`、`*.svc.test`、`foo.svc.test`）或验证名本身（留空时默认
`_acme-challenge.svc.test.`）；两种证书的 DNS-01 验证名都是 `_acme-challenge.svc.test.`。
JSON 请求也接受 `order` / `name` / `txt` 等字段别名。`POST /challenges/register` 与
`/challenges/delete` 在 `Accept: application/json` 或路径以 `.json` 结尾时返回 JSON。

## ACME DNS-01 挑战

多笔订单（例如 `svc.test.` 与 `*.svc.test.`）并行申请证书时共用同一个验证名，登记与清理按
**订单号** 进行，规则如下：

- **应答包含所有活动订单的 TXT 值**，同一值只返回一条；某个值要等 **最后一笔** 引用它的
  订单清理后才从应答中消失。TXT 查询与 `ANY` 查询都会带上这些值。
- **同号同值重试** 是幂等确认（同值多单也各自保留引用计数）；**同号换值** 被拒绝（400），
  当前应答不变。
- **已清理的订单不能被迟到的登记恢复**：清理只把订单标记为 `deleted`，行保留在库中，
  再次用同一订单号登记会被拒绝（400）。
- **整版发布保留活动挑战**：发布只替换版本快照，挑战是独立状态，发布后 TXT 应答不变。
- **CNAME 与挑战互斥**：验证名已有 CNAME 时拒绝登记（400）；某名称有活动挑战时，整版发布
  中该名称的 CNAME 会被整版拒绝（400）。两者都在同一 SQLite 写事务内检查，交错执行时
  也只会有一方成功。
- 登记/清理提交成功后立即换内存视图，**下一次查询立刻反映结果**；写入失败时沿用当前应答
  （已提交状态不变），**重启后从已提交的订单状态恢复**。

状态存在 SQLite `challenges` 表中（`order_id` 主键、`state` 为 `active`/`deleted`），
与区域版本共用同一数据库与命名卷。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `ZONE_DB` | `./data/zone.db`（镜像内 `/data/zone.db`） | SQLite 路径 |
| `DNS_BIND` / `DNS_PORT` | `0.0.0.0` / `5353` | UDP 权威 DNS 监听 |
| `WEB_HOST` / `WEB_PORT` | `0.0.0.0` / `8000` | 网页监听 |
| `DNS_QUERY_HOST` | `127.0.0.1` | 网页发起查询的目标地址 |
| `REFRESH_INTERVAL` | `2.0` | 内存快照与 DB 对账周期（秒） |

## 验证

```bash
python3 tests/e2e_test.py    # 区域发布/解析/原子性/恢复
python3 tests/acme_test.py   # ACME DNS-01 挑战：多单合并、去重、重试、清理、CNAME 互斥、并发、恢复
```

`e2e_test.py` 覆盖：事务原子性（唯一约束触发半途失败 → 无半版）、整版校验拒绝（悬空/循环/外部目标/
类型冲突/非法地址/区域外名称）、链式解析与 NXDOMAIN/REFUSED/NODATA、发布期间并发查询的
单版本一致性、写入失败（DB 路径被替换为目录 → 500、旧版照常应答、恢复后可继续发布）、
重启后版本与记录完整恢复。

`acme_test.py` 覆盖：apex 与通配符两笔订单共用一个验证名且同应答返回；同值只返回一条、最后
一笔引用清理后才移除；同号同值幂等重试、同号换值拒绝；已清理订单拒绝迟到登记；整版发布
保留活动挑战；验证名已是 CNAME 时拒绝登记、有活动挑战时拒绝发布该名 CNAME（含交错并发）；
JSON/网页两条登记与清理路径；真实 UDP TXT 核对接口；写入失败沿用当前应答；重启恢复已提交
订单。
