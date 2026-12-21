#!/usr/bin/env python3
"""Minimal stdlib NATS + JetStream lab client for the P3 Docker RC 3-node cluster.

Runs inside a python:3.12-slim helper container attached to the isolated lab
network (no host ports, no third-party NATS client). Implements the NATS text
protocol (CONNECT/PING/PONG/SUB/PUB/HPUB, MSG/HMSG) and the JetStream API
($JS.API.*) needed to verify: R3 stream + leader election, Nats-Msg-Id
deduplication, durable pull consumer, ack-wait redelivery, and consumer
recovery across a stream-leader kill.

Phases (orchestrated by nats_isolated_lab.sh):
  phase1               create R3 stream, publish/dedupe, durable consume, redelivery
  phase2 --t0-ms N     after leader kill: detect new leader, verify messages, publish+consume
  phase3 --t0-ms N     after node rejoin: wait R3 healthy, publish+consume, write summary
"""
import json
import os
import secrets
import socket
import sys
import time
import urllib.request
from datetime import datetime, timezone

LAB = "/lab"
STATE_FILE = os.path.join(LAB, "nats-lab-state.json")
SUMMARY_FILE = os.path.join(LAB, "nats-lab-summary.json")
NODES = ["p3-nats-1", "p3-nats-2", "p3-nats-3"]
STREAM = "P3_LAB"
DURABLE = "lab-durable"
NATS_VERSION = "2.15.4"


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_json(node, path, timeout=5):
    with urllib.request.urlopen(f"http://{node}:8222{path}", timeout=timeout) as r:
        return json.loads(r.read().decode())


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"checks": []}


def save_state(st):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2, sort_keys=True)


def add_check(st, name, ok, detail=""):
    c = {"name": name, "pass": bool(ok), "detail": detail if isinstance(detail, str) else json.dumps(detail)}
    st["checks"].append(c)
    print(f"CHECK {name}: {'PASS' if ok else 'FAIL'} {c['detail']}", flush=True)
    return bool(ok)


# --------------------------------------------------------------------------
# NATS text protocol client
# --------------------------------------------------------------------------
def parse_headers(raw):
    text = raw.decode("utf-8", "replace")
    lines = text.split("\r\n")
    status = None
    headers = {}
    if lines and lines[0].startswith("NATS/1.0"):
        rest = lines[0][len("NATS/1.0"):].strip()
        if rest:
            status = rest
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers, status


class Nats:
    def __init__(self, host, port=4222):
        self.host = host
        self.port = port
        self.sock = socket.create_connection((host, port), timeout=15)
        self.sock.settimeout(15)
        self.buf = b""
        self._sid = 0
        line = self._read_line()
        if not line.startswith(b"INFO "):
            raise RuntimeError(f"unexpected greeting from {host}: {line[:80]!r}")
        self.info = json.loads(line[5:].decode())
        connect = {
            "verbose": False, "pedantic": False, "headers": True,
            "no_responders": True, "protocol": 1, "name": "p3-nats-lab",
            "lang": "python", "version": "0.1",
        }
        self._send(b"CONNECT " + json.dumps(connect).encode() + b"\r\nPING\r\n")
        while True:
            f = self._read_frame()
            if f["type"] == "PONG":
                break

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _send(self, data):
        self.sock.sendall(data)

    def _recv_more(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("connection closed")
        self.buf += chunk

    def _read_line(self):
        while b"\r\n" not in self.buf:
            self._recv_more()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n):
        while len(self.buf) < n:
            self._recv_more()
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def _read_frame(self):
        while True:
            line = self._read_line()
            if not line:
                continue
            if line == b"PING":
                self._send(b"PONG\r\n")
                continue
            if line == b"PONG":
                return {"type": "PONG"}
            if line.startswith(b"+OK"):
                continue
            if line.startswith(b"-ERR"):
                raise RuntimeError("NATS -ERR: " + line.decode("utf-8", "replace"))
            if line.startswith(b"INFO "):
                continue
            parts = line.split()
            t = parts[0]
            if t == b"MSG":
                subject = parts[1].decode()
                sid = parts[2].decode()
                if len(parts) == 4:
                    reply, size = None, int(parts[3])
                else:
                    reply, size = parts[3].decode(), int(parts[4])
                data = self._read_exact(size)
                self._read_exact(2)
                return {"type": "MSG", "subject": subject, "sid": sid, "reply": reply, "headers": {}, "status": None, "data": data}
            if t == b"HMSG":
                subject = parts[1].decode()
                sid = parts[2].decode()
                if len(parts) == 5:
                    reply, hlen, tlen = None, int(parts[3]), int(parts[4])
                else:
                    reply, hlen, tlen = parts[3].decode(), int(parts[4]), int(parts[5])
                raw = self._read_exact(tlen)
                self._read_exact(2)
                headers, status = parse_headers(raw[:hlen])
                return {"type": "HMSG", "subject": subject, "sid": sid, "reply": reply, "headers": headers, "status": status, "data": raw[hlen:]}
            # ignore unknown protocol lines

    def subscribe(self, subject):
        self._sid += 1
        sid = str(self._sid)
        self._send(b"SUB " + subject.encode() + b" " + sid.encode() + b"\r\n")
        return sid

    def unsubscribe(self, sid):
        self._send(b"UNSUB " + sid.encode() + b"\r\n")

    def flush(self, timeout=10):
        self._send(b"PING\r\n")
        deadline = time.time() + timeout
        while time.time() < deadline:
            f = self._read_frame()
            if f["type"] == "PONG":
                return
        raise TimeoutError("flush/PONG timeout")

    def publish(self, subject, data=b"", headers=None, reply=None):
        if isinstance(data, str):
            data = data.encode()
        if headers:
            hdr = b"NATS/1.0\r\n" + b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items()) + b"\r\n"
            args = [subject] + ([reply] if reply else [])
            head = ("HPUB " + " ".join(args) + f" {len(hdr)} {len(hdr) + len(data)}\r\n").encode()
            self._send(head + hdr + data + b"\r\n")
        else:
            args = [subject] + ([reply] if reply else [])
            head = ("PUB " + " ".join(args) + f" {len(data)}\r\n").encode()
            self._send(head + data + b"\r\n")

    def next_frame_for(self, sid, timeout):
        deadline = time.time() + timeout
        while True:
            rem = deadline - time.time()
            if rem <= 0:
                return None
            self.sock.settimeout(max(0.05, rem))
            try:
                f = self._read_frame()
            except socket.timeout:
                return None
            if f["type"] in ("MSG", "HMSG") and f["sid"] == sid:
                return f

    def request(self, subject, data=b"", timeout=10):
        inbox = "_INBOX." + secrets.token_hex(10)
        sid = self.subscribe(inbox)
        self.publish(subject, data, reply=inbox)
        f = self.next_frame_for(sid, timeout)
        self.unsubscribe(sid)
        if f is None:
            raise TimeoutError(f"no response for request {subject}")
        if f.get("status") and not str(f["status"]).startswith("200"):
            raise RuntimeError(f"status {f['status']} for {subject}: {f['data'][:200]!r}")
        return f


def connect_any(nodes):
    last = None
    for n in nodes:
        for _ in range(20):
            try:
                return Nats(n)
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(0.25)
    raise RuntimeError(f"could not connect to any NATS node {nodes}: {last}")


def js_req(n, op, body=None, timeout=10):
    payload = json.dumps(body).encode() if body is not None else b""
    f = n.request("$JS.API." + op, payload, timeout=timeout)
    j = json.loads(f["data"].decode())
    if "error" in j:
        raise RuntimeError(f"JS {op} error: {j['error']}")
    return j


def js_publish(n, subject, payload, msg_id):
    inbox = "_INBOX." + secrets.token_hex(10)
    sid = n.subscribe(inbox)
    if isinstance(payload, str):
        payload = payload.encode()
    n.publish(subject, payload, headers={"Nats-Msg-Id": msg_id}, reply=inbox)
    f = n.next_frame_for(sid, 10)
    n.unsubscribe(sid)
    if f is None:
        raise TimeoutError(f"no JetStream pub ack for {msg_id}")
    if f.get("status") and not str(f["status"]).startswith("200"):
        raise RuntimeError(f"JS publish status {f['status']} for {msg_id}: {f['data'][:200]!r}")
    return json.loads(f["data"].decode())


def js_publish_retry(n, subject, payload, msg_id, timeout=15.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            return js_publish(n, subject, payload, msg_id)
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(0.5)
    raise RuntimeError(f"js_publish_retry {msg_id} failed: {last}")


def ack_meta(msg):
    r = msg.get("reply") or ""
    toks = r.split(".")
    # NATS 2.15 ack reply: $JS.ACK.<stream>.<consumer>.<delivered>.<sseq>.<dseq>.<ts>.<pending>[....]
    # (older/variant forms may carry domain/account tokens before <stream>; locate by name)
    try:
        idx = toks.index(STREAM)
        # tokens: $JS ACK <stream> <consumer> <delivered> <sseq> <dseq> <ts> <pending> [...]
        return {"delivered": int(toks[idx + 2]), "sseq": int(toks[idx + 3]), "dseq": int(toks[idx + 4]),
                "pending": int(toks[idx + 6]), "reply": r}
    except Exception:  # noqa: BLE001
        return {"reply": r}


def delivered_seq(ci):
    d = ci.get("delivered")
    if isinstance(d, dict):
        return d.get("consumer_seq")
    return d


def ack(n, msg):
    if not msg.get("reply"):
        raise RuntimeError("message has no ack reply subject")
    n.publish(msg["reply"], b"+ACK")
    n.flush()


def consumer_info(n):
    return js_req(n, f"CONSUMER.INFO.{STREAM}.{DURABLE}")


def stream_info(n):
    return js_req(n, f"STREAM.INFO.{STREAM}")


def stream_summary(info):
    cluster = info.get("cluster") or {}
    state = info.get("state") or {}
    reps = cluster.get("replicas") or []
    sreps = state.get("replicas") or []
    return {
        "leader": cluster.get("leader"),
        "cluster_replicas": [{"name": r.get("name"), "current": r.get("current"), "active": r.get("active"), "offline": r.get("offline")} for r in reps],
        "state_replicas": [{"name": r.get("name"), "current": r.get("current"), "active": r.get("active"), "lag": r.get("lag")} for r in sreps],
        "num_replicas_config": (info.get("config") or {}).get("num_replicas"),
        "messages": state.get("messages"),
        "first_seq": state.get("first_seq"),
        "last_seq": state.get("last_seq"),
        "consumer_count": state.get("consumer_count"),
    }


def current_replica_names(summary):
    """Stream-INFO in NATS 2.15 exposes replicas under cluster.replicas (the
    leader is separate; state.replicas is absent). Count leader + current,
    non-offline replicas."""
    names = set()
    leader = summary.get("leader")
    if leader in NODES:
        names.add(leader)
    for r in summary.get("cluster_replicas") or []:
        if r.get("current") and not r.get("offline"):
            names.add(r.get("name"))
    return names


def state_replicas_current(summary, expected=3):
    return len(current_replica_names(summary)) == expected


def fetch_one(n, expires_ns=1_000_000_000, wait=4.0):
    inbox = "_INBOX." + secrets.token_hex(10)
    sid = n.subscribe(inbox)
    n.publish(f"$JS.API.CONSUMER.MSG.NEXT.{STREAM}.{DURABLE}", json.dumps({"batch": 1, "expires": expires_ns, "no_wait": False}), reply=inbox)
    f = n.next_frame_for(sid, wait)
    n.unsubscribe(sid)
    if f is None:
        return None
    status = str(f.get("status") or "")
    if status.startswith("404") or status.startswith("408"):
        return None
    if f.get("status") and not (status.startswith("200") or status == "100"):
        raise RuntimeError(f"fetch status {status}: {f['data'][:200]!r}")
    if not f.get("reply") and not f.get("data"):
        return None
    return f


def fetch_until(n, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        m = fetch_one(n)
        if m is not None:
            return m
    return None


def monitor_snapshot():
    out = {"varz": {}, "routez": {}, "jsz": {}, "healthz": {}}
    for node in NODES:
        try:
            v = http_json(node, "/varz")
            out["varz"][node] = {
                "server_name": v.get("server_name"), "version": v.get("version"),
                "port": v.get("port"), "http_port": v.get("http_port"),
                "cluster": (v.get("cluster") or {}).get("name"),
                "cluster_urls": (v.get("cluster") or {}).get("urls"),
                "route_pool_size": (v.get("cluster") or {}).get("pool_size"),
                "jetstream_enabled": bool(v.get("jetstream")),
                "connections": v.get("connections"),
            }
        except Exception as e:  # noqa: BLE001
            out["varz"][node] = {"error": str(e)}
        try:
            r = http_json(node, "/routez")
            peers = sorted({x.get("remote_name") for x in r.get("routes", [])})
            out["routez"][node] = {"num_routes": r.get("num_routes"), "peers": peers}
        except Exception as e:  # noqa: BLE001
            out["routez"][node] = {"error": str(e)}
        try:
            j = http_json(node, "/jsz")
            out["jsz"][node] = {
                "streams": j.get("streams"), "messages": j.get("messages"), "consumers": j.get("consumers"),
                "meta_cluster": j.get("meta_cluster"),
            }
        except Exception as e:  # noqa: BLE001
            out["jsz"][node] = {"error": str(e)}
        try:
            out["healthz"][node] = http_json(node, "/healthz")
        except Exception as e:  # noqa: BLE001
            out["healthz"][node] = {"error": str(e)}
    return out


# --------------------------------------------------------------------------
# Phases
# --------------------------------------------------------------------------
def phase1():
    st = load_state()
    st["started_utc"] = utcnow()
    st["checks"] = []

    # 1) cluster routes + monitors (poll until mesh is formed)
    mon = None
    for _ in range(160):
        mon = monitor_snapshot()
        ok = True
        for node in NODES:
            rz = mon["routez"].get(node, {})
            if not (rz.get("num_routes", 0) >= 2 and set(rz.get("peers", [])) == set(NODES) - {node}):
                ok = False
        if ok and all(mon["varz"].get(n, {}).get("jetstream_enabled") for n in NODES):
            break
        time.sleep(0.25)
    st["monitor_initial"] = mon
    add_check(st, "cluster_routes_full_mesh", all(
        mon["routez"].get(n, {}).get("num_routes", 0) >= 2 and set(mon["routez"].get(n, {}).get("peers", [])) == set(NODES) - {n}
        for n in NODES), mon["routez"])
    add_check(st, "varz_3_nodes_P3-DOCKER_jetstream", all(
        mon["varz"].get(n, {}).get("server_name") == n and mon["varz"].get(n, {}).get("cluster") == "P3-DOCKER"
        and mon["varz"].get(n, {}).get("jetstream_enabled") for n in NODES),
        {n: mon["varz"].get(n) for n in NODES})
    add_check(st, "nats_server_version_2.15.4", all(mon["varz"].get(n, {}).get("version") == NATS_VERSION for n in NODES),
              {n: mon["varz"].get(n, {}).get("version") for n in NODES})
    add_check(st, "all_3_healthz_ok", all(mon["healthz"].get(n, {}).get("status") == "ok" for n in NODES),
              {n: mon["healthz"].get(n) for n in NODES})

    n = connect_any(NODES)
    st["connected_node"] = n.host

    # 2) R3 JetStream stream + leader election
    cfg = {
        "name": STREAM,
        "subjects": ["p3.lab.>"],
        "retention": "limits",
        "storage": "file",
        "num_replicas": 3,
        "discard": "old",
        "max_msgs": 10000,
        "max_bytes": 104857600,
        "max_msg_size": -1,
        "duplicate_window": 300000000000,
    }
    si, last_err = None, None
    for _ in range(120):
        try:
            si = js_req(n, f"STREAM.CREATE.{STREAM}", cfg, timeout=8)
            break
        except Exception as e:  # noqa: BLE001
            last_err = str(e)
            time.sleep(0.5)
    if si is None:
        add_check(st, "stream_create", False, last_err)
        save_state(st)
        return 1
    add_check(st, "stream_create_num_replicas_3", (si.get("config") or {}).get("num_replicas") == 3, (si.get("config") or {}).get("num_replicas"))

    ss = {}
    for _ in range(160):
        ss = stream_summary(stream_info(n))
        if ss["leader"] and state_replicas_current(ss, 3):
            break
        time.sleep(0.25)
    st["stream_initial"] = ss
    st["leader_initial"] = ss["leader"]
    add_check(st, "jetstream_R3_leader_and_3_current_replicas", bool(ss["leader"]) and state_replicas_current(ss, 3), ss)

    # 3) publish 6 unique + duplicate Nats-Msg-Id dedupe + 4 more
    pubs = []
    for i in range(1, 7):
        pubs.append(js_publish(n, f"p3.lab.msg.{i}", f"message-{i}", f"lab-msg-{i}"))
    add_check(st, "publish_6_unique_seq_1_6", [p.get("seq") for p in pubs] == [1, 2, 3, 4, 5, 6] and not any(p.get("duplicate") for p in pubs), pubs)
    dup = js_publish(n, "p3.lab.msg.1", "message-1-duplicate-attempt", "lab-msg-1")
    info_after_dup = stream_info(n)
    add_check(st, "duplicate_Nats-Msg-Id_deduped", bool(dup.get("duplicate")) and (info_after_dup.get("state") or {}).get("messages") == 6,
              {"duplicate_response": dup, "messages": (info_after_dup.get("state") or {}).get("messages")})
    for i in range(7, 11):
        pubs.append(js_publish(n, f"p3.lab.msg.{i}", f"message-{i}", f"lab-msg-{i}"))
    ss10 = stream_summary(stream_info(n))
    add_check(st, "stream_messages_10_after_unique_publishes", ss10["messages"] == 10, {"messages": ss10["messages"], "first": ss10["first_seq"], "last": ss10["last_seq"]})

    # 4) durable pull consumer, ack all 10
    ccfg = {
        "stream_name": STREAM,
        "config": {
            "durable_name": DURABLE,
            "name": DURABLE,
            "ack_policy": "explicit",
            "ack_wait": 2000000000,
            "deliver_policy": "all",
            "replay_policy": "instant",
            "filter_subject": "p3.lab.>",
            "max_deliver": 5,
            "max_ack_pending": 100,
        },
    }
    ci = js_req(n, f"CONSUMER.DURABLE.CREATE.{STREAM}.{DURABLE}", ccfg, timeout=10)
    st["consumer_config"] = {k: ci.get(k) for k in ("name", "stream_name", "config") if k in ci}
    consumed = []
    for _ in range(10):
        m = fetch_until(n, timeout=8)
        if m is None:
            break
        meta = ack_meta(m)
        consumed.append({"subject": m["subject"], "data": m["data"].decode("utf-8", "replace"), **meta})
        ack(n, m)
    cinfo = consumer_info(n)
    st["consumer_after_consume"] = {k: cinfo.get(k) for k in ("num_pending", "num_ack_pending", "num_redelivered", "delivered", "ack_floor", "name")}
    add_check(st, "durable_consumer_received_and_acked_10", len(consumed) == 10 and cinfo.get("num_pending") == 0 and cinfo.get("num_ack_pending") == 0 and delivered_seq(cinfo) == 10,
              {"received": len(consumed), "consumer": st["consumer_after_consume"]})

    # 5) redelivery: publish #11, fetch, do NOT ack, wait past ack_wait=2s, fetch again
    js_publish(n, "p3.lab.msg.11", "message-11-redelivery", "lab-msg-11")
    m1 = fetch_until(n, timeout=8)
    meta1 = ack_meta(m1) if m1 else {}
    cinfo1 = consumer_info(n)
    add_check(st, "delivered_unacked_pending_ack", m1 is not None and meta1.get("delivered") == 1 and cinfo1.get("num_ack_pending", 0) >= 1,
              {"meta": meta1, "num_ack_pending": cinfo1.get("num_ack_pending")})
    time.sleep(3.2)  # ack_wait is 2s
    m2 = fetch_until(n, timeout=8)
    meta2 = ack_meta(m2) if m2 else {}
    st["redelivery"] = {"first": meta1, "second": meta2}
    add_check(st, "redelivery_after_ack_wait_delivered_count_2", m2 is not None and meta2.get("sseq") == meta1.get("sseq") and meta2.get("delivered", 0) >= 2,
              {"first": meta1, "second": meta2})
    if m2 is not None:
        ack(n, m2)
    cinfo2 = consumer_info(n)
    st["consumer_after_redelivery_ack"] = {k: cinfo2.get(k) for k in ("num_pending", "num_ack_pending", "num_redelivered", "delivered", "ack_floor", "name")}
    add_check(st, "redelivered_message_acked_pending_drained", cinfo2.get("num_pending") == 0 and cinfo2.get("num_ack_pending") == 0, st["consumer_after_redelivery_ack"])

    ss11 = stream_summary(stream_info(n))
    st["stream_before_failover"] = ss11
    st["messages_before_failover"] = ss11["messages"]
    add_check(st, "stream_has_11_messages_before_failover", ss11["messages"] == 11, {"messages": ss11["messages"]})
    st["leader_initial"] = ss11["leader"] or st.get("leader_initial")
    st["phase1_done_utc"] = utcnow()
    save_state(st)
    n.close()
    print("PHASE1_DONE leader=" + str(st["leader_initial"]), flush=True)
    return 0


def phase2(t0_ms):
    st = load_state()
    old_leader = st.get("leader_initial")
    survivors = [x for x in NODES if x != old_leader]
    n = connect_any(survivors)
    st["phase2_connected_node"] = n.host
    info, new_leader, last_err = None, None, None
    while time.time() * 1000 - t0_ms < 60000:
        try:
            info = stream_info(n)
            new_leader = (info.get("cluster") or {}).get("leader")
            if new_leader and new_leader != old_leader:
                break
        except Exception as e:  # noqa: BLE001
            last_err = str(e)
        time.sleep(0.25)
    election_ms = int(time.time() * 1000 - t0_ms)
    st["leader_after_kill"] = new_leader
    st["leader_election_ms"] = election_ms
    ss = stream_summary(info) if info else {}
    st["stream_after_failover"] = ss
    add_check(st, "new_stream_leader_elected_after_kill", bool(new_leader) and new_leader != old_leader, {"old_leader": old_leader, "new_leader": new_leader, "election_ms": election_ms, "last_err": last_err})
    reps_current = sorted(current_replica_names(ss))
    add_check(st, "stream_messages_11_preserved_after_leader_kill", ss.get("messages") == 11, {"messages": ss.get("messages"), "state_replicas": ss.get("state_replicas")})
    add_check(st, "quorum_2_of_3_replicas_current_during_failover", len(reps_current) >= 2, {"current_replicas": reps_current})

    # publish 2 new messages through surviving cluster and consume via the SAME durable
    p12 = js_publish_retry(n, "p3.lab.msg.12", "message-12-after-failover", "lab-msg-12")
    p13 = js_publish_retry(n, "p3.lab.msg.13", "message-13-after-failover", "lab-msg-13")
    ss13 = stream_summary(stream_info(n))
    st["messages_after_failover"] = ss13["messages"]
    add_check(st, "publish_after_failover_seq_12_13", p12.get("seq") == 12 and p13.get("seq") == 13 and ss13["messages"] == 13, {"p12": p12, "p13": p13, "messages": ss13["messages"]})
    got = []
    for _ in range(2):
        m = fetch_until(n, timeout=10)
        if m is None:
            break
        got.append({"data": m["data"].decode("utf-8", "replace"), **ack_meta(m)})
        ack(n, m)
    cinfo = consumer_info(n)
    st["consumer_after_failover"] = {k: cinfo.get(k) for k in ("num_pending", "num_ack_pending", "num_redelivered", "delivered", "ack_floor", "name")}
    add_check(st, "durable_consumer_resumed_after_leader_change", [g["data"] for g in got] == ["message-12-after-failover", "message-13-after-failover"] and cinfo.get("num_pending") == 0 and cinfo.get("num_ack_pending") == 0,
              {"got": got, "consumer": st["consumer_after_failover"]})
    st["phase2_done_utc"] = utcnow()
    save_state(st)
    n.close()
    print("PHASE2_DONE old_leader=%s new_leader=%s election_ms=%s" % (old_leader, new_leader, election_ms), flush=True)
    return 0


def phase3(t0_ms):
    st = load_state()
    old_leader = st.get("leader_initial")
    n = connect_any(NODES)
    st["phase3_connected_node"] = n.host
    ss, mon, rejoined = {}, None, False
    while time.time() * 1000 - t0_ms < 90000:
        try:
            ss = stream_summary(stream_info(n))
            mon = monitor_snapshot()
            routes_ok = all(mon["routez"].get(x, {}).get("num_routes", 0) >= 2 and set(mon["routez"].get(x, {}).get("peers", [])) == set(NODES) - {x} for x in NODES)
            health_ok = all(mon["healthz"].get(x, {}).get("status") == "ok" for x in NODES)
            if ss["leader"] and state_replicas_current(ss, 3) and routes_ok and health_ok:
                rejoined = True
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.25)
    rejoin_ms = int(time.time() * 1000 - t0_ms)
    st["rejoin_ms"] = rejoin_ms
    st["stream_after_rejoin"] = ss
    st["monitor_final"] = mon
    add_check(st, "killed_node_rejoined_R3_all_3_current", rejoined, {"rejoin_ms": rejoin_ms, "stream": ss})
    add_check(st, "routes_and_health_full_mesh_after_rejoin", mon is not None and all(
        mon["routez"].get(x, {}).get("num_routes", 0) >= 2 and set(mon["routez"].get(x, {}).get("peers", [])) == set(NODES) - {x} and mon["healthz"].get(x, {}).get("status") == "ok"
        for x in NODES), {"routez": mon["routez"] if mon else None})
    add_check(st, "messages_13_preserved_after_rejoin", ss.get("messages") == 13, {"messages": ss.get("messages")})
    add_check(st, "leader_valid_after_rejoin", bool(ss.get("leader")), {"leader": ss.get("leader")})

    # final publish/consume after rejoin
    p14 = js_publish_retry(n, "p3.lab.msg.14", "message-14-after-rejoin", "lab-msg-14")
    ss14 = stream_summary(stream_info(n))
    m = fetch_until(n, timeout=10)
    ok_consume = False
    meta = {}
    if m is not None:
        meta = ack_meta(m)
        ok_consume = m["data"].decode("utf-8", "replace") == "message-14-after-rejoin"
        ack(n, m)
    cinfo = consumer_info(n)
    st["consumer_final"] = {k: cinfo.get(k) for k in ("num_pending", "num_ack_pending", "num_redelivered", "delivered", "ack_floor", "name")}
    st["stream_final"] = ss14
    st["messages_final"] = ss14["messages"]
    add_check(st, "publish_and_consume_after_rejoin_message_14", p14.get("seq") == 14 and ok_consume and ss14.get("messages") == 14 and cinfo.get("num_pending") == 0 and cinfo.get("num_ack_pending") == 0,
              {"p14": p14, "redelivery_meta": meta, "consumer": st["consumer_final"], "messages": ss14.get("messages")})

    # meta cluster leader (JetStream metadata quorum) from /jsz
    try:
        mc = mon["jsz"].get("p3-nats-1", {}).get("meta_cluster") or next((mon["jsz"].get(x, {}).get("meta_cluster") for x in NODES if mon["jsz"].get(x, {}).get("meta_cluster")), None)
        st["meta_cluster_final"] = mc
        add_check(st, "jetstream_meta_quorum_leader_elected", bool(mc and mc.get("leader")), mc)
    except Exception as e:  # noqa: BLE001
        add_check(st, "jetstream_meta_quorum_leader_elected", False, str(e))

    st["finished_utc"] = utcnow()
    st["all_pass"] = all(c["pass"] for c in st.get("checks", []))
    summary = {
        "lab": "P3 Docker RC NATS 3-node JetStream cluster (isolated p3natstest project)",
        "scope": "single-host Docker bridge network; LOCAL_LAB only, not multi-host; no TLS/auth; manual leader kill via docker stop",
        "nats_version": NATS_VERSION,
        "generated_utc": st["finished_utc"],
        "started_utc": st.get("started_utc"),
        "stream": STREAM,
        "subjects": ["p3.lab.>"],
        "num_replicas": 3,
        "durable_consumer": DURABLE,
        "leader_initial": old_leader,
        "leader_after_kill": st.get("leader_after_kill"),
        "leader_election_ms": st.get("leader_election_ms"),
        "node_rejoin_ms": rejoin_ms,
        "messages_before_failover": st.get("messages_before_failover"),
        "messages_after_failover": st.get("messages_after_failover"),
        "messages_final": st.get("messages_final"),
        "duplicate_publish_deduped": next((c["pass"] for c in st["checks"] if c["name"] == "duplicate_Nats-Msg-Id_deduped"), None),
        "redelivery_observed": next((c["pass"] for c in st["checks"] if c["name"] == "redelivery_after_ack_wait_delivered_count_2"), None),
        "consumer_resumed_after_failover": next((c["pass"] for c in st["checks"] if c["name"] == "durable_consumer_resumed_after_leader_change"), None),
        "checks_total": len(st["checks"]),
        "checks_passed": sum(1 for c in st["checks"] if c["pass"]),
        "all_pass": st["all_pass"],
        "checks": st["checks"],
        "details": {
            "stream_initial": st.get("stream_initial"),
            "stream_before_failover": st.get("stream_before_failover"),
            "stream_after_failover": st.get("stream_after_failover"),
            "stream_after_rejoin": st.get("stream_after_rejoin"),
            "stream_final": st.get("stream_final"),
            "consumer_after_consume": st.get("consumer_after_consume"),
            "consumer_after_redelivery_ack": st.get("consumer_after_redelivery_ack"),
            "consumer_after_failover": st.get("consumer_after_failover"),
            "consumer_final": st.get("consumer_final"),
            "redelivery": st.get("redelivery"),
            "meta_cluster_final": st.get("meta_cluster_final"),
        },
        "limitations": [
            "Single-host Docker bridge network only; NOT real multi-host or network-partition HA.",
            "Leader failure simulated by docker stop of the stream-leader container; failover time is a single-run observation, not an SLA.",
            "No TLS, no auth/accounts, no NKey/JWT; plaintext internal network only (local RC).",
            "No two-node-down / quorum-loss / split-brain test; old leader not rejoined as a different identity; no stream mirroring or multi-region.",
            "JetStream is at-least-once; dedupe window is bounded (300s configured); business idempotency remains PostgreSQL's fenced ledger.",
        ],
        "state_file": STATE_FILE,
    }
    with open(SUMMARY_FILE, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
    save_state(st)
    n.close()
    print(f"CHECKS {summary['checks_passed']}/{summary['checks_total']} PASS all_pass={summary['all_pass']}", flush=True)
    print("NATS_LAB_PASS" if summary["all_pass"] else "NATS_LAB_FAIL", flush=True)
    return 0 if summary["all_pass"] else 1


if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) > 1 else "phase1"
    t0 = 0
    if "--t0-ms" in sys.argv:
        t0 = int(sys.argv[sys.argv.index("--t0-ms") + 1])
    try:
        if phase == "phase1":
            sys.exit(phase1())
        elif phase == "phase2":
            sys.exit(phase2(t0))
        elif phase == "phase3":
            sys.exit(phase3(t0))
        else:
            print("unknown phase", phase)
            sys.exit(64)
    except Exception as exc:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"PHASE_ERROR {phase}: {type(exc).__name__}: {exc}", flush=True)
        sys.exit(1)
