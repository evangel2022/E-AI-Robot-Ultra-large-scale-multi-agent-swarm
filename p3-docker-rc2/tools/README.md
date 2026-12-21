# p3-docker-tools — Workload, Validation, and Fault-Probe CLI

`p3-docker-tools` is the one-shot CLI used by the P3 Docker RC test/fault scripts. It is built from `../build/workspace/crates/p3-docker-tools` and is already present in the `p3-runtime:local` image (built via `Dockerfile.fast` from `build/prebuilt/p3-docker-tools`).

It can:

- **seed** workloads (`seed --workflow <id> --tasks <n> --steps <n> --delay-ms <ms>`),
- **wait** for a workflow to reach a terminal state,
- **validate** a workflow independently from raw DB rows (digests, steps, results, effects),
- **export** a consistent snapshot of P3 tables to JSONL for the verifier,
- **counts**, `get-task`, `list`,
- run real-PostgreSQL lease/fencing/checkpoint probes:
  `fault-race`, `fault-stale`, `fault-takeover`, `corrupt-checkpoint`.

All commands print one compact JSON document to stdout; `ok` is always present. Exit code 0 means `ok:true`, non-zero means a failed check or setup error. DSN passwords are never printed (masked DSN/redacted output). The CLI never resets or truncates the database; fault probes/seed only write to the DSN you give them (in the Compose stack that is the `p3swarm` DB).

## Usage inside the Compose stack

The `p3-tools` service is a `--profile tools` one-shot container with the `P3_DSN` environment variable and `/evidence` mounted to the project's evidence volume. Run from the repository root (after `.env` exists):

```bash
# seed a workflow (12 tasks, 4 steps, 60 ms per step)
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml \
  --profile tools run --rm --no-deps -T p3-tools \
  seed --workflow demo-wf --tasks 12 --steps 4 --delay-ms 60

# validate it from raw DB rows
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml \
  --profile tools run --rm --no-deps -T p3-tools validate --workflow demo-wf
```

The automated suites (`tests/container-suite.ps1`, `tests/soak-rc2.ps1`, `tests/fault-core-extra.ps1`, `scripts/fault-suite.ps1`) call this CLI themselves; use them for the standard workflows and evidence format. See [docs/01-DEPLOYMENT.md](../../docs/01-DEPLOYMENT.md), [docs/05-PERFORMANCE.md](../../docs/05-PERFORMANCE.md), and [docs/06-FAULT-TESTING.md](../../docs/06-FAULT-TESTING.md).

## Build (only if you need to rebuild the tool)

With the vendored workspace and Rust toolchain (1.100.1 in the acceptance environment):

```bash
cd p3-docker-rc2/build/workspace
cargo build --release --offline -p p3-docker-tools
```

The official Docker image uses the prebuilt binary; rebuilding it is not required to run the RC. See the source under `build/workspace/crates/p3-docker-tools/` for the complete subcommand list and `--help`.

## Notes and limits

- `p3-tools` is a **test/workload driver**, not part of the fenced runtime path. It does not bypass database guards; all claims/commits are subject to the same PostgreSQL fencing/lease rules.
- Fault probes intentionally test failure paths (expired leases, stale tokens, corrupt checkpoints). Run them only through the fault suite on a stack you can disturb; do not run CHK01-style corruption against a stack whose evidence you want to keep.
- Outbox rows are DB-internal persistent records; this CLI does not implement an Outbox→NATS relay, and pending rows are not cleared by the runtime.
