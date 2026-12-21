# P3 Docker RC — PostgreSQL 16 primary/standby + NATS 3-node JetStream lab report

**Owner:** `docker-pg-nats-dev` (task-29) · **Scope:** single Windows host + Docker Desktop Linux engine · **Location:** `p3-docker/deploy/{postgres,nats}`, `p3-docker/scripts/pg_{backup,restore}.sh`, `p3-docker/artifacts/pg-nats-lab/`.
**Status:** PostgreSQL isolated lab **10/10 PASS**; backup/restore (schema + non-empty) **PASS**; NATS isolated lab **25/25 PASS**. Official `p3docker` compose stack was only exercised read-only after bring-up (plus one early standby stop/restart during bring-up, see §2).

> This is a **LOCAL single-host Docker bridge** lab. No multi-host, network-partition, quorum-loss, TLS/auth, automated-failover or RPO/RTO SLA claims are made.

## 1. Deliverables

| Path | Contents |
|---|---|
| `deploy/postgres/Dockerfile`, `pg-entrypoint.sh`, `pg_hba.conf`, `init/10-replication.sh`, `init/001_init.sql` (= `20-p3-schema.sql` = `p3/sql/001_init.sql`, sha256 `2d7dd77a…`), `pg-healthcheck-primary.sh`, `pg-healthcheck-standby.sh`, `promote-standby.sh`, `README.md` | `p3-postgres:local` (`FROM postgres:16`), one image for `P3_ROLE=primary|standby` |
| `deploy/nats/Dockerfile`, `nats-server` (v2.15.4 ELF), `nats-1.conf`..`nats-3.conf`, `README.md` | `p3-nats:local` (`FROM alpine:3.20`, non-root uid 10002, configs baked) |
| `scripts/pg_backup.sh`, `scripts/pg_restore.sh` | logical backup + scratch-DB restore/verification helpers (no password in argv/logs) |
| `artifacts/pg-nats-lab/**` | scripts, logs, summaries, dumps used to produce this report |

Compose contract (lead-owned `p3-docker/compose.yaml`): project `p3docker`; network `p3docker-net`; services `p3-postgres-primary`/`p3-postgres-standby`/`p3-nats-1..3`; containers `p3docker-db-primary`, `p3docker-db-standby`, `p3docker-nats-1..3`; volumes `p3-pg-primary-data`, `p3-pg-standby-data`, `p3-nats-1-data`..`3`; DB `p3swarm`, user `p3`; **no host ports published** for DB/NATS. Healthcheck commands: `/usr/local/bin/pg-healthcheck-primary.sh`, `/usr/local/bin/pg-healthcheck-standby.sh`, `wget -q -O- http://127.0.0.1:8222/healthz | grep -q ok`.

### Bring-up bugs found & fixed during integration (for troubleshooting docs)

1. **PG init deadlock**: passing `synchronous_standby_names='*'`/`synchronous_commit=on` on the command line also configured the official entrypoint's *temporary init server*. `CREATE DATABASE p3swarm` blocked in `wait_event=SyncRep` before any standby could exist → compose waited forever on primary healthy. **Fix:** command line no longer sets sync; `init/10-replication.sh` runs `ALTER SYSTEM SET synchronous_standby_names='*'; ALTER SYSTEM SET synchronous_commit='on';` after init starts (writes `postgresql.auto.conf` only; final server starts sync). Confirmed in scratch PG16 that sync names + zero connected standbys blocks even `CREATE TABLE`.
2. **Standby crash loop**: `-c primary_conninfo_keepalive=on` is not a PostgreSQL server GUC → `FATAL: unrecognized configuration parameter`. **Fix:** removed (only `wal_receiver_timeout=30s` remains).
3. `pg_restore.sh` initially used invalid `CREATE DATABASE ... OWNER CURRENT_USER`; fixed by omitting `OWNER` (defaults to current role).

## 2. PostgreSQL 16 primary + standby

Config: `synchronous_standby_names='*'`, `synchronous_commit=on`, `wal_level=replica`, `max_wal_senders=10`, `hot_standby=on`, `wal_keep_size=256MB`; HBA: local trust, TCP `scram-sha-256`, `host replication replicator 0.0.0.0/0 scram-sha-256` (+ `::/0`). Replication role `replicator` password comes from `P3_REPL_PASSWORD` (psql `\getenv`; never argv/SQL file). Standby: `pg_basebackup -Fp -Xs -R --checkpoint=fast` from `p3-postgres-primary`, retries + cleans partial PGDATA without `PG_VERSION`; existing cluster reused on restart. Credentials only from compose `.env`/container env; no secrets in image or repo.

### 2.1 Official compose pair — read-only check (before the official run/fault window)

Log: `logs/pg-official-replication.log` (2026-12-20T19:22 local / 11:22Z). Both `p3docker-db-primary` and `p3docker-db-standby` healthy.
- `synchronous_standby_names=*`, `synchronous_commit=on`, `wal_level=replica`, `hot_standby=on`; `pg_stat_replication = walreceiver|streaming|sync|1`.
- Standby: `pg_is_in_recovery()=t`; `pg_stat_wal_receiver = streaming|p3-postgres-primary:5432`.
- Probe table created + committed on primary → row visible on standby; standby stop → primary write blocked until standby returned; restart → healthy+sync; drop of probe table replicated; probe removed afterwards. (One early run had broken shell quoting; that log was removed.)
- Clean read-only snapshot after the official run came back up: `logs/pg-nats-official-readonly.log` (2026-12-20T11:29:54Z) — all 12 `p3docker-*` containers healthy; primary `walreceiver|streaming|sync|1`; standby `in_recovery=true`, `wal_receiver=streaming|p3-postgres-primary:5432`; all three NATS `/healthz` `{"status":"ok"}`, `server_name p3-nats-1..3`, cluster `P3-DOCKER`, `routez.num_routes=8` each; `docker port` empty for primary, standby and NATS 1–3 (no published host ports). PG data counts were live (run in progress) and are recorded only as a snapshot, not a lab assertion.
- `logs/pg-nats-official-readonly-partial-during-faults.log`: later read-only snapshot taken **while the lead/fault suite was intentionally stopping/removing NATS and standby containers**; PG primary was healthy and serving rows, but the NATS/standby "No such container" lines in that file are a fault-window observation, not a health claim. This lab did not stop/restart official containers after the team declared the stack official.

### 2.2 Isolated lab — `p3pgtest-*` project (containers, network `p3pgtest-net`, volumes `p3pgtest-pg-primary-data`/`p3pgtest-pg-standby-data`), same image and cap profile; removed afterwards

Script: `pg_isolated_lab.sh` · log: `logs/pg-isolated-lab.log` · facts: `pg-lab-facts.env` · summary: `pg-isolated-lab-summary.json` — **10/10 checks PASS**, run 2026-12-20T11:24:29Z–11:24:43Z.

| Check | Result |
|---|---|
| Primary healthcheck | PASS — healthy in **1631 ms** |
| Standby healthcheck (`pg_is_in_recovery()=t`) | PASS — healthy in **3072 ms** |
| Sync streaming replication | PASS — `*|on|replica`; `walreceiver|streaming|sync|1`; wal_receiver `streaming|p3-postgres-primary:5432` |
| Committed row visible on standby | PASS — row id=1 committed on primary, observed on standby |
| Write blocked while standby stopped | PASS — `pg_stat_replication` NONE; bounded client (`timeout 8`) rc=**124** (blocked in SyncRep) |
| Standby restart → sync restored | PASS — healthy + `sync_state=sync` in **199 ms**; rows on standby = 2 |
| Manual promotion accepts writes | PASS — promote rc 0; `pg_is_in_recovery()=f`; new write rc 0; **RTO 644 ms** (stop primary→new write); sync names reset to `''` |
| Committed rows retained (RPO 0) | PASS — rows before 3 → after failover 4 (3 retained + 1 new) |
| Fencing counter non-rollback | PASS — `p3_fencing_counter` 10 → 20 across promotion |
| Old primary kept stopped (no dual primary) | PASS — old primary `Exited (0)`, not rejoined |

**Synchronous replication behaviour (important):** with `synchronous_standby_names='*'` and zero connected standbys, PostgreSQL 16 blocks **all** commits (even `CREATE TABLE`; verified in scratch). Therefore stopping the standby while workload runs **stalls primary writes** until it returns — the availability trade-off of RPO 0. A client-side timeout did **not** cancel the commit wait: in the isolated lab the `timeout 8` INSERT was still committed server-side when the standby returned (the retry hit a duplicate-key error). Do not stop the standby during active workload unless this blocking is the scenario under test. After manual promotion the helper resets sync names so the promoted server (with no standby) accepts writes; until a new standby is attached, post-promotion RPO is no longer guarded.

**Manual promotion helper:** `docker exec -u root p3docker-db-standby /usr/local/bin/pg-promote-standby.sh` (after stopping old primary and keeping it stopped). It runs `pg_ctl promote -w`, then `ALTER SYSTEM RESET synchronous_standby_names` + `ALTER SYSTEM SET synchronous_commit='on'` + `pg_reload_conf()`. **NOT automated:** the compose DNS name `p3-postgres-primary` still points at the stopped old primary; the application DSN must be switched manually to the promoted container. Automated failover/client DSN switching, old-primary re-clone/rejoin, split-brain prevention are **NOT_RUN / NOT_IMPLEMENTED**. `pg-healthcheck-standby.sh` intentionally turns unhealthy after promotion.

## 3. Backup / restore

Scripts use only container env (`PGPASSWORD` inside the container); no secret in host argv/logs; output default `artifacts/pg-nats-lab/backups/`; read-only against the official primary.

- **Schema backup + restore** (`logs/pg-backup-restore-test.log`, `logs/pg-restore-verify.log`): `pg_backup.sh` dumped official `p3swarm` → `pgrestore-src.dump` **49,329 bytes**, sha256 `c119561e48bf0d25d5163007d5bf8d549543df6704d7c469f9c8d7e22f85c668`, 16 tables, `pg_restore -l` OK; `.sha256` + `.meta` written. `pg_restore.sh` into fresh `p3swarm_restore_verify` in isolated `p3pgtest-restore` (postgres:16, own volume/network): sha OK, **16/16 tables, 0 row-count mismatches, 12 `p3_*` triggers**; scratch DB not present on official primary; official `p3_tasks` untouched. Safety guard: `--db p3swarm` refused, exit 65. Official DB was empty at backup time (0 rows).
- **Non-empty round-trip** (`logs/pg-nonempty-restore-test.log`, `logs/pg-restore-nonempty-verify.log`): restored schema into scratch `p3swarm_restore_seed`, inserted 2 `p3_run_meta`, 2 `p3_workflows`, 2 `p3_tasks`, set `p3_fencing_counter=7`, backed up with `pg_backup.sh` → `pgrestore-seeded.dump` **49,656 bytes**, sha256 `2e65941828720b01fa247fe83f347c2dee802894014bf267e75d5cabb64d8f62`; restored into fresh `p3swarm_restore_verify` → **16/16 tables, 0 mismatches**, values/statuses/fencing counter 7/12 triggers independently spot-checked. Official `p3_tasks` count changed only due to the concurrent official run (not by this lab; the lab only read it).
- Summary: `pg-backup-restore-summary.json`.
- Limits: logical only — no WAL archiving/PITR, no scheduling/off-host/encrypted storage, no restore into the official primary volume. `.meta` counts are read after `pg_dump`, so during active writes they may not equal the dump snapshot; count verification is intended for quiescent DBs.

## 4. NATS 3-node JetStream cluster

Image `p3-nats:local`: alpine:3.20 + nats-server **v2.15.4** (from GitHub release, verified `-v` in alpine and in image), non-root 10002, configs baked. `server_name p3-nats-1..3`; client `0.0.0.0:4222`; cluster `P3-DOCKER`, route `0.0.0.0:6222`, routes to the other two peers; monitor `0.0.0.0:8222`; JetStream store `/data/jetstream`, `max_memory_store 128MB`, `max_file_store 1GB`; `max_payload 4MB`. No host ports.

**Route count note:** on NATS 2.15 `routez.num_routes` is **8** per healthy node (observed on both the official and isolated cluster), not 2: default route pool `pool_size: 3` → 4 connections to each peer. Verify by grouping `remote_name` (both peers present) + `varz.cluster.name=P3-DOCKER`. Official read-only checks (19:25 local): all three `/healthz` ok, version 2.15.4, `routez` 8 with both peers, `/jsz` meta leader `p3-nats-3`, `cluster_size 3`, `quorum_needed 2`.

### Isolated lab — `p3natstest-*` containers/volumes, network `p3natstest-net`, same image/configs; removed afterwards

Script: `nats_isolated_lab.sh` + stdlib client `nats_lab.py` (no third-party NATS lib; runs in `python:3.12-slim` helper on the lab network, no published ports). Log: `logs/nats-isolated-lab.log`; state/summary: `nats-lab-state.json`, `nats-lab-summary.json`. **25/25 checks PASS**, 2026-12-20T11:28:19Z–11:28:30Z.

| Check | Result |
|---|---|
| Full mesh / routes | PASS — 3 nodes, each `routez.num_routes=8`, peers both other nodes; `varz` server_name p3-nats-1..3, cluster `P3-DOCKER`, JetStream enabled, v2.15.4; all `/healthz` ok |
| R3 stream + leader | PASS — `P3_LAB` subjects `p3.lab.>`, `num_replicas=3`, file storage; leader `p3-nats-1`; replicas `p3-nats-2, p3-nats-3` both current (via `STREAM.INFO.cluster`) |
| Duplicate `Nats-Msg-Id` | PASS — 6 unique published (seq 1–6); re-publish `lab-msg-1` → `{"stream":"P3_LAB","seq":1,"duplicate":true}`; message count stayed 6; then 4 more → 10 |
| Durable pull consumer | PASS — `lab-durable`, explicit ack, `ack_wait=2s`, `max_deliver=5`, filter `p3.lab.>`; received+acked 10; `num_pending=0`, `num_ack_pending=0`, delivered consumer_seq 10 |
| Ack-wait redelivery | PASS — `lab-msg-11` fetched (delivered=1, sseq=11, dseq=11), left unacked; `num_ack_pending=1`; after 3.2 s fetched again (delivered=**2**, sseq=11, dseq=12); acked → pending 0; stream 11 msgs |
| Stream-leader kill + re-election | PASS — `docker stop p3natstest-nats-1` returned in **186 ms**; new leader `p3-nats-2` detected **334 ms** after stop began; 11 messages preserved; current replicas `p3-nats-2,p3-nats-3` (2/3 quorum) |
| Publish/consume during failover | PASS — seq 12,13 published; same durable resumed (got `message-12-after-failover`, `message-13-after-failover`), acked; pending 0; stream 13 msgs |
| Node restart → rejoin | PASS — restart `p3natstest-nats-1`; **2920 ms** to 3/3 current replicas + full mesh + health; messages 13 preserved |
| Final publish/consume | PASS — seq 14 published/consumed/acked; stream 14 msgs; consumer pending 0; `/jsz` meta leader elected (`p3-nats-3` in this run) |

Notes/limits: leader failure is a graceful `docker stop` of the stream-leader container on one host; failover/rejoin times are single-run observations, not SLAs. Not tested: two-node-down/quorum loss, network partitions, host crash, TLS/auth/accounts/NKey/JWT (live config is plaintext on the private bridge only), stream mirroring/multi-region, non-leader failure in isolation. NATS is at-least-once; `Nats-Msg-Id` dedupe window is bounded (300 s set in lab); business idempotency remains PostgreSQL's fenced ledger. The image enables JetStream only — stream replication is chosen by clients; official runtime stream R3 setup was not verified by this lab. Cleanup confirmed: no `p3natstest-*` or `p3pgtest-*` containers, volumes or networks remain.

## 5. Reproduce

```bash
# all WSL commands below run from the repo root path <workspace>
# PG isolated lab (creates + removes p3pgtest-*; touches nothing official)
wsl -d Ubuntu-20.04 -e bash p3-docker/artifacts/pg-nats-lab/pg_isolated_lab.sh
# Backup official primary (read-only) and restore into isolated scratch container
wsl -d Ubuntu-20.04 -e bash p3-docker/artifacts/pg-nats-lab/pg_backup_restore_test.sh
# Non-empty round-trip entirely in scratch container (does not write official DB)
wsl -d Ubuntu-20.04 -e bash p3-docker/artifacts/pg-nats-lab/pg_nonempty_restore_test.sh
# NATS isolated lab (creates + removes p3natstest-*; touches nothing official)
wsl -d Ubuntu-20.04 -e bash p3-docker/artifacts/pg-nats-lab/nats_isolated_lab.sh
# Standalone helpers (see deploy READMEs)
wsl -d Ubuntu-20.04 -e bash p3-docker/scripts/pg_backup.sh [--container ... --db ... --out ... --label ...]
wsl -d Ubuntu-20.04 -e bash p3-docker/scripts/pg_restore.sh <backup.dump> --container <scratch-container> --db p3swarm_restore_verify [--keep]
```

## 6. Evidence index (`artifacts/pg-nats-lab/`)

- `logs/pg-isolated-lab.log`, `pg-lab-facts.env`, `pg-isolated-lab-summary.json`, `pg_isolated_lab.sh`
- `logs/pg-official-replication.log`, `pg_official_check.sh`; `logs/pg-nats-official-readonly.log` (clean, 11:29:54Z), `logs/pg-nats-official-readonly-partial-during-faults.log`, `official_readonly_snapshot.sh`
- `logs/pg-backup-restore-test.log`, `logs/pg-restore-verify.log`, `pg-backup-restore-summary.json`, `pg_backup_restore_test.sh`
- `logs/pg-nonempty-restore-test.log`, `logs/pg-restore-nonempty-verify.log`, `pg_nonempty_restore_test.sh`; `backups/pgrestore-src.dump*`, `backups/pgrestore-seeded.dump*`, `backups/p3swarm-20261220T112451Z.dump*`
- `logs/nats-isolated-lab.log`, `nats-lab-summary.json`, `nats-lab-state.json`, `nats-lab-facts.env`, `nats_isolated_lab.sh`, `nats_lab.py`
- `checksums.sha256` — sha256 of the evidence files above (excludes itself and `downloads/`).
