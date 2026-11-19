#!/usr/bin/env python3
"""End-to-end verification for ACME DNS-01 challenges on the svc.test. zone.

Covers:
  * two orders for svc.test. and *.svc.test. share _acme-challenge.svc.test.;
    both TXT values are in one real UDP answer
  * duplicate values appear once and survive until the last referencing order
    is cleaned up; cleanup by order id
  * retry with same order id + same value is a no-op; a different value is
    rejected and the served set is unchanged
  * a cleaned-up order cannot be revived by a late registration
  * a full-version publish keeps active challenges; queries reflect them
  * a validation name that is already a CNAME rejects registration; a name
    with an active challenge rejects publishing a CNAME for it (both orders
    of interleaving)
  * after each successful register/cleanup a fresh query reflects it at once
  * write failure keeps the current answer; restart recovers committed orders

Run with: python3 tests/acme_test.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

import dnslib
import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

WEB = "http://127.0.0.1:18100"
DNS_PORT = 15354
LOG = "/tmp/zonedns-acme-server.log"

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    mark = "PASS" if cond else "FAIL"
    line = f"[{mark}] {name}"
    if detail and not cond:
        line += f"  -- {detail}"
    print(line, flush=True)


def dns_query(name, qtype="TXT"):
    pkt = dnslib.DNSRecord.question(name, qtype).send("127.0.0.1", DNS_PORT, timeout=3)
    return dnslib.DNSRecord.parse(pkt)


def txt_of(resp):
    """TXT values in the answer, in order, as plain strings."""
    return [b"".join(rr.rdata.data).decode() for rr in resp.rr if dnslib.QTYPE[rr.rtype] == "TXT"]


def txt_set(resp):
    return sorted(txt_of(resp))


def register(order_id, domain, value):
    return httpx.post(WEB + "/challenges/register",
                      data={"order_id": order_id, "domain": domain, "value": value},
                      timeout=10)


def cleanup(order_id):
    return httpx.post(WEB + "/challenges/delete", data={"order_id": order_id}, timeout=10)


def publish(text, note=""):
    return httpx.post(WEB + "/publish", data={"zone_text": text, "note": note}, timeout=10)


def wait_ready(proc, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"app exited early with {proc.returncode}; see {LOG}")
        try:
            if httpx.get(WEB + "/api/current", timeout=2).status_code == 200:
                dns_query("svc.test.", "A")
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("app did not become ready; see " + LOG)


def start_app(dbpath):
    env = dict(
        os.environ,
        ZONE_DB=dbpath,
        DNS_BIND="127.0.0.1",
        DNS_PORT=str(DNS_PORT),
        WEB_HOST="127.0.0.1",
        WEB_PORT="18100",
        REFRESH_INTERVAL="0.5",
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"], cwd=ROOT, env=env,
        stdout=open(LOG, "ab"), stderr=subprocess.STDOUT,
    )
    wait_ready(proc)
    return proc


def stop_app(proc):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


ACME = "_acme-challenge.svc.test."


def test_store_challenge_rules(tmp):
    """Store-level invariants without the web layer."""
    from app.store import (ChallengeAlreadyCleaned, ChallengeNameConflict,
                           ChallengeValueConflict, Store)
    db = os.path.join(tmp, "unit-challenges.db")
    store = Store(db)
    store.init()
    store.publish([("web.svc.test.", "A", "10.0.0.1", 60)])

    check("unit: register creates active row",
          store.register_challenge("o1", "_acme-challenge.svc.test.", "v1") is True)
    check("unit: same order+value retry is a no-op",
          store.register_challenge("o1", "_acme-challenge.svc.test.", "v1") is False)
    try:
        store.register_challenge("o1", "_acme-challenge.svc.test.", "v2")
        check("unit: same order different value rejected", False)
    except ChallengeValueConflict:
        check("unit: same order different value rejected", True)

    row, was_active = store.delete_challenge("o1")
    check("unit: cleanup reports the removed order", row["value"] == "v1" and was_active)
    row, was_active = store.delete_challenge("o1")
    check("unit: cleanup is idempotent", row is not None and was_active is False)
    try:
        store.register_challenge("o1", "_acme-challenge.svc.test.", "v1")
        check("unit: cleaned order cannot be re-registered", False)
    except ChallengeAlreadyCleaned:
        check("unit: cleaned order cannot be re-registered", True)

    # publish CNAME for a name with an active challenge -> whole version rejected
    store.register_challenge("o2", "_acme-challenge.svc.test.", "v2")
    try:
        store.publish([("web.svc.test.", "A", "10.0.0.1", 60),
                       ("_acme-challenge.svc.test.", "CNAME", "web.svc.test.", 60)])
        check("unit: publish CNAME with active challenge raises", False)
    except ChallengeNameConflict:
        check("unit: publish CNAME with active challenge raises", True)
    check("unit: rejected publish did not move the pointer",
          store.current_version_id() == 1)

    # registration against a published CNAME is rejected
    store.delete_challenge("o2")
    vid, _ = store.publish([("web.svc.test.", "A", "10.0.0.1", 60),
                            ("_acme-challenge.svc.test.", "CNAME", "web.svc.test.", 60)])
    try:
        store.register_challenge("o3", "_acme-challenge.svc.test.", "v3")
        check("unit: register under a published CNAME rejected", False)
    except ChallengeNameConflict:
        check("unit: register under a published CNAME rejected", True)
    check("unit: rejected register left no row", store.challenge("o3") is None)


def test_store_concurrent_race(tmp):
    """Two writers race: register vs publish-CNAME must never both succeed."""
    import threading

    from app.store import ChallengeNameConflict, Store

    db = os.path.join(tmp, "unit-race.db")
    store = Store(db)
    store.init()
    store.publish([("web.svc.test.", "A", "10.0.0.1", 60)])

    for i in range(15):
        # start each round with neither a challenge nor the CNAME
        store.delete_challenge(f"race-{i}")
        store.publish([("web.svc.test.", "A", "10.0.0.1", 60)])
        results = {}

        def reg():
            try:
                store.register_challenge(f"race-{i}", "_acme-challenge.svc.test.", "v")
                results["reg"] = "ok"
            except ChallengeNameConflict:
                results["reg"] = "conflict"

        def pub():
            try:
                store.publish([("web.svc.test.", "A", "10.0.0.1", 60),
                               ("_acme-challenge.svc.test.", "CNAME", "web.svc.test.", 60)])
                results["pub"] = "ok"
            except ChallengeNameConflict:
                results["pub"] = "conflict"

        t1, t2 = threading.Thread(target=reg), threading.Thread(target=pub)
        t1.start(); t2.start(); t1.join(); t2.join()
        if results.get("reg") == "ok" and results.get("pub") == "ok":
            check(f"unit: store race never both succeed (#{i})", False, str(results))
            return
    check("unit: store race never both succeed", True)


def main():
    tmp = tempfile.mkdtemp(prefix="zonedns-acme-")
    db = os.path.join(tmp, "zone.db")
    open(LOG, "w").close()
    test_store_challenge_rules(tmp)
    test_store_concurrent_race(tmp)
    proc = start_app(db)
    try:
        # publish a base zone so normal resolution exists alongside challenges
        r = publish("web A 10.0.0.1 60\n", note="base")
        check("acme: publish base zone -> 303", r.status_code == 303)

        # 1. empty challenge state: name does not exist in the zone either
        resp = dns_query(ACME)
        check("acme: no challenges -> NXDOMAIN",
              dnslib.RCODE[resp.header.rcode] == "NXDOMAIN" and not resp.rr,
              str(txt_set(resp)))

        # 2. two orders, apex + wildcard, both map to the same validation name
        r = register("order-apex", "svc.test", "value-apex-111")
        check("acme: register apex order -> 303", r.status_code == 303, str(r.status_code))
        r = register("order-wild", "*.svc.test.", "value-wild-222")
        check("acme: register wildcard order -> 303", r.status_code == 303, str(r.status_code))
        resp = dns_query(ACME)
        check("acme: one answer carries both order values",
              txt_set(resp) == ["value-apex-111", "value-wild-222"], str(txt_set(resp)))
        check("acme: challenge answer is authoritative NOERROR",
              dnslib.RCODE[resp.header.rcode] == "NOERROR" and resp.header.aa == 1)

        # 3. web query page issues the real UDP query too
        r = httpx.get(WEB + "/query", params={"name": ACME, "qtype": "TXT"}, timeout=5)
        check("acme: web query shows challenge TXT",
              "value-apex-111" in r.text and "value-wild-222" in r.text)

        # 4. same-value dedupe and last-reference cleanup
        r = register("order-apex-2", "svc.test.", "value-apex-111")
        check("acme: register duplicate value under new order -> 303",
              r.status_code == 303)
        resp = dns_query(ACME)
        check("acme: duplicate value returned once",
              txt_of(resp).count("value-apex-111") == 1, str(txt_of(resp)))
        r = cleanup("order-apex")
        check("acme: cleanup one order -> 303", r.status_code == 303)
        resp = dns_query(ACME)
        check("acme: value shared by two orders survives first cleanup",
              txt_set(resp) == ["value-apex-111", "value-wild-222"], str(txt_set(resp)))
        r = cleanup("order-apex-2")
        resp = dns_query(ACME)
        check("acme: value removed when last referencing order cleaned",
              txt_set(resp) == ["value-wild-222"], str(txt_set(resp)))

        # 5. retry same order+value is idempotent; changed value is rejected
        r = register("order-wild", "*.svc.test", "value-wild-222")
        check("acme: same order+value retry accepted", r.status_code == 303)
        resp = dns_query(ACME)
        check("acme: retry leaves answer unchanged",
              txt_set(resp) == ["value-wild-222"], str(txt_set(resp)))
        r = register("order-wild", "*.svc.test", "value-wild-CHANGED")
        check("acme: same order, different value -> rejected", r.status_code == 400,
              f"got {r.status_code}")
        resp = dns_query(ACME)
        check("acme: rejected change leaves answer unchanged",
              txt_set(resp) == ["value-wild-222"], str(txt_set(resp)))

        # 6. a cleaned-up order cannot be revived late
        r = cleanup("order-wild")
        resp = dns_query(ACME)
        check("acme: cleanup removes last order's value", txt_set(resp) == [], str(txt_set(resp)))
        r = register("order-wild", "*.svc.test", "value-wild-222")
        check("acme: late re-registration of cleaned order -> rejected",
              r.status_code == 400, f"got {r.status_code}")
        resp = dns_query(ACME)
        check("acme: cleaned order stays gone", txt_set(resp) == [], str(txt_set(resp)))

        # 7. a full-version publish keeps active challenges
        register("order-a", "svc.test", "value-a")
        register("order-b", "*.svc.test", "value-b")
        before = txt_set(dns_query(ACME))
        r = publish("web A 10.0.0.9 60\napi CNAME web\n", note="v2")
        check("acme: publish with active challenges -> 303", r.status_code == 303)
        after = txt_set(dns_query(ACME))
        check("acme: publish preserves active challenges",
              before == after == ["value-a", "value-b"], f"{before} -> {after}")

        # 8. CNAME <-> challenge conflicts, publish first
        r = publish("web A 10.0.0.1 60\n" + f"{ACME} CNAME web\n", note="cname first")
        check("acme: publish CNAME for name with active challenge -> 400",
              r.status_code == 400, f"got {r.status_code}")
        resp = dns_query(ACME)
        check("acme: rejected CNAME leaves challenge answers intact",
              txt_set(resp) == ["value-a", "value-b"], str(txt_set(resp)))
        cur = httpx.get(WEB + "/api/current", timeout=5).json()
        check("acme: rejected CNAME version not current",
              not any(rec["type"] == "CNAME" and rec["name"] == ACME
                      for rec in cur["records"]))

        # 9. register first, then publish CNAME -> rejected, and reverse order
        #    (registration against an already-published CNAME -> rejected)
        cleanup("order-a")
        cleanup("order-b")
        r = publish("web A 10.0.0.1 60\n" + f"{ACME} CNAME web\n", note="cname now")
        check("acme: publish CNAME when challenges cleaned -> 303", r.status_code == 303)
        r = register("order-cname", "svc.test", "value-cname")
        check("acme: register under existing CNAME -> rejected", r.status_code == 400,
              f"got {r.status_code}")
        resp = dns_query(ACME, "CNAME")
        check("acme: CNAME still served after rejected registration",
              [(str(rr.rname), str(rr.rdata)) for rr in resp.rr]
              == [(ACME, "web.svc.test.")],
              str([(str(rr.rname), str(rr.rdata)) for rr in resp.rr]))
        # restore zone without the CNAME so later steps start clean
        r = publish("web A 10.0.0.1 60\n", note="no cname")
        check("acme: publish without CNAME -> 303", r.status_code == 303)

        # 9b. API/JSON surfaces + real-answer check endpoint
        r = httpx.post(WEB + "/api/challenges/register",
                       json={"order_id": "order-json", "domain": "svc.test",
                             "value": "value-json"},
                       timeout=10)
        check("acme: JSON API register -> 200", r.status_code == 200 and r.json()["ok"],
              f"{r.status_code} {r.text[:120]}")
        r = httpx.post(WEB + "/api/challenges/register",
                       json={"order": "order-json", "name": "svc.test",
                             "txt": "value-json-other"},
                       timeout=10)
        check("acme: JSON API value change rejected -> 400",
              r.status_code == 400, f"got {r.status_code}")
        r = httpx.get(WEB + "/api/challenges/check", params={"order_id": "order-json"},
                      timeout=10)
        body = r.json()
        check("acme: check endpoint issues real query and finds value",
              r.status_code == 200 and body["name"] == ACME
              and "value-json" in body["answer"]
              and body["orders"][0]["in_answer"] is True, str(body)[:200])
        r = httpx.post(WEB + "/api/challenges/delete", json={"order_id": "order-json"},
                       timeout=10)
        check("acme: JSON API cleanup -> 200", r.status_code == 200 and r.json()["ok"])
        r = httpx.post(WEB + "/api/challenges/delete", json={"order_id": "order-json"},
                       timeout=10)
        body2 = r.json()
        check("acme: JSON API repeated cleanup is idempotent",
              r.status_code == 200 and body2["ok"] and body2["deleted"] is False,
              f"{r.status_code} {body2}")
        r = httpx.post(WEB + "/api/challenges/delete", json={"order_id": "never-seen"},
                       timeout=10)
        check("acme: JSON API cleanup of unknown order -> 404", r.status_code == 404,
              f"got {r.status_code}")
        r = httpx.post(WEB + "/api/challenges/register",
                       json={"order_id": "order-json", "domain": "svc.test",
                             "value": "value-json"}, timeout=10)
        check("acme: JSON API cannot revive cleaned order -> 400", r.status_code == 400,
              f"got {r.status_code}")
        resp = dns_query(ACME)
        check("acme: cleaned JSON order not served", txt_set(resp) == [], str(txt_set(resp)))

        # 9c. ANY query merges challenge TXT values
        register("order-any-a", "svc.test", "value-any-a")
        register("order-any-b", "*.svc.test", "value-any-b")
        resp = dns_query(ACME, "ANY")
        check("acme: ANY query returns challenge TXT values",
              txt_set(resp) == ["value-any-a", "value-any-b"], str(txt_set(resp)))
        resp = dns_query(ACME, "A")
        check("acme: non-TXT qtype on challenge-only name -> NODATA",
              dnslib.RCODE[resp.header.rcode] == "NOERROR" and not resp.rr,
              f"rcode={dnslib.RCODE[resp.header.rcode]}")
        cleanup("order-any-a")
        cleanup("order-any-b")

        # 9d. interleaved register/publish: exactly one side wins, never both
        import threading as _th
        outcomes = []

        def _reg(tag):
            outcomes.append(("reg", register(tag, "svc.test", "v-" + tag).status_code))

        def _pub():
            outcomes.append(("pub", publish(
                "web A 10.0.0.1 60\n" + f"{ACME} CNAME web\n", note="race").status_code))

        for _ in range(6):
            outcomes.clear()
            publish("web A 10.0.0.1 60\n", note="reset")
            t1 = _th.Thread(target=_reg, args=("race-" + str(_),))
            t2 = _th.Thread(target=_pub)
            t1.start(); t2.start(); t1.join(); t2.join()
            reg_ok = any(k == "reg" and s == 303 for k, s in outcomes)
            pub_ok = any(k == "pub" and s == 303 for k, s in outcomes)
            check(f"acme: interleaved register/publish never both win (#{_})",
                  not (reg_ok and pub_ok), str(outcomes))
        # leave a clean slate
        for o in [c["order_id"] for c in httpx.get(WEB + "/api/challenges", timeout=5).json()]:
            cleanup(o)
        publish("web A 10.0.0.1 60\n", note="clean")

        # 10. write failure keeps serving committed state; restart recovers
        register("order-p", "svc.test", "value-p")
        register("order-q", "*.svc.test", "value-q")
        before = txt_set(dns_query(ACME))
        os.rename(db, db + ".real")
        os.mkdir(db)
        try:
            r = register("order-r", "svc.test", "value-r")
            check("acme: register write failure -> 500", r.status_code == 500,
                  f"got {r.status_code}")
            r = cleanup("order-p")
            check("acme: cleanup write failure -> 500", r.status_code == 500,
                  f"got {r.status_code}")
            resp = dns_query(ACME)
            check("acme: write failure keeps current answer",
                  txt_set(resp) == before, f"{before} -> {txt_set(resp)}")
        finally:
            os.rmdir(db)
            os.rename(db + ".real", db)
        time.sleep(1.2)
        resp = dns_query(ACME)
        check("acme: answer unchanged after write-failure recovery",
              txt_set(resp) == before, str(txt_set(resp)))
        r = register("order-r", "svc.test", "value-r")
        check("acme: register works again after recovery", r.status_code == 303)
        r = cleanup("order-q")
        check("acme: cleanup works again after recovery", r.status_code == 303)

        committed = txt_set(dns_query(ACME))
        check("acme: expected committed set before restart",
              committed == ["value-p", "value-r"], str(committed))
        active_before = httpx.get(WEB + "/api/challenges", timeout=5).json()
    finally:
        stop_app(proc)

    proc = start_app(db)  # same DB file
    try:
        resp = dns_query(ACME)
        check("acme: restart restores committed challenge answers",
              txt_set(resp) == ["value-p", "value-r"], str(txt_set(resp)))
        active_after = httpx.get(WEB + "/api/challenges", timeout=5).json()
        check("acme: restart restores active order list", active_after == active_before,
              f"{active_before} != {active_after}")
        r = cleanup("order-p")
        check("acme: cleanup after restart works", r.status_code == 303)
        resp = dns_query(ACME)
        check("acme: post-restart cleanup reflected immediately",
              txt_set(resp) == ["value-r"], str(txt_set(resp)))
        r = register("order-p", "svc.test", "value-p")
        check("acme: deleted order stays deleted after restart", r.status_code == 400)
    finally:
        stop_app(proc)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("failed checks:")
        for name in FAIL:
            print("  -", name)
    shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
