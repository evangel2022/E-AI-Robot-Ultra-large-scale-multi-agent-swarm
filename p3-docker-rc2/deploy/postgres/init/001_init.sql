-- P3 reliability schema: authoritative leases, fencing tokens, checkpoints,
-- fenced result/effect boundary, events and outbox.
-- Isolated databases only: p3swarm (official-local), p3test (tests), p3ha (local HA lab).
-- Never apply to p1swarm/p2swarm/p2control. P3 does not alter P2 tables.

CREATE TABLE IF NOT EXISTS p3_run_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Table-based monotonic fence counter: transactional, replicated with the DB.
-- Never use a rollback-able/advisory-only counter for fencing authority.
CREATE TABLE IF NOT EXISTS p3_fencing_counter (
    id INT PRIMARY KEY CHECK (id = 1),
    value BIGINT NOT NULL CHECK (value >= 0)
);
INSERT INTO p3_fencing_counter(id, value) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION p3_fencing_counter_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'p3 fencing counter row cannot be deleted' USING ERRCODE='P0001';
    END IF;
    IF NEW.id <> 1 THEN
        RAISE EXCEPTION 'p3 fencing counter id cannot change' USING ERRCODE='P0001';
    END IF;
    IF NEW.value <= OLD.value THEN
        RAISE EXCEPTION 'p3 fencing counter regression/reset rejected: % -> %', OLD.value, NEW.value USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_fencing_counter_guard ON p3_fencing_counter;
CREATE TRIGGER p3_fencing_counter_guard BEFORE UPDATE OR DELETE ON p3_fencing_counter FOR EACH ROW EXECUTE FUNCTION p3_fencing_counter_guard();

CREATE TABLE IF NOT EXISTS p3_nodes (
    node_id TEXT PRIMARY KEY,
    host_label TEXT NOT NULL,
    boot_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','OFFLINE')),
    agents_total INT NOT NULL DEFAULT 0,
    restart_count INT NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    stopped_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS p3_agents (
    agent_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    team TEXT NOT NULL DEFAULT 'general',
    concurrency_limit INT NOT NULL CHECK (concurrency_limit > 0),
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','OFFLINE')),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS p3_schedulers (
    scheduler_id TEXT PRIMARY KEY,
    boot_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','STOPPED')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    stopped_at TIMESTAMPTZ,
    restart_count INT NOT NULL DEFAULT 0,
    claim_wins INT NOT NULL DEFAULT 0,
    claim_rejections INT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS p3_workflows (
    workflow_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('RUNNING','SUCCEEDED','FAILED','CANCELLED')),
    state_version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    finished_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS p3_tasks (
    task_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES p3_workflows(workflow_id) ON DELETE RESTRICT,
    task_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING','LEASED','RUNNING','SUCCEEDED','FAILED','CANCELLED')),
    payload JSONB NOT NULL,
    input_digest TEXT NOT NULL,
    checkpointable BOOLEAN NOT NULL DEFAULT TRUE,
    steps INT NOT NULL DEFAULT 4 CHECK (steps >= 0),
    attempt INT NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts INT NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    fencing_token BIGINT NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
    lease_generation BIGINT NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
    current_checkpoint_id UUID,
    current_checkpoint_version INT NOT NULL DEFAULT 0 CHECK (current_checkpoint_version >= 0),
    state_version BIGINT NOT NULL DEFAULT 1,
    idempotency_key TEXT NOT NULL UNIQUE,
    result_ref TEXT,
    last_error TEXT,
    available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS p3_tasks_ready_idx ON p3_tasks(status, available_at, created_at, task_id);
CREATE INDEX IF NOT EXISTS p3_tasks_workflow_idx ON p3_tasks(workflow_id);
CREATE INDEX IF NOT EXISTS p3_tasks_checkpoint_idx ON p3_tasks(current_checkpoint_id);

CREATE TABLE IF NOT EXISTS p3_leases (
    task_id TEXT PRIMARY KEY REFERENCES p3_tasks(task_id) ON DELETE RESTRICT,
    lease_id UUID NOT NULL UNIQUE,
    lease_owner TEXT NOT NULL,
    owner_node_id TEXT NOT NULL,
    lease_until TIMESTAMPTZ NOT NULL,
    lease_generation BIGINT NOT NULL,
    fencing_token BIGINT NOT NULL UNIQUE,
    state_version BIGINT NOT NULL DEFAULT 1,
    heartbeat_at TIMESTAMPTZ NOT NULL,
    attempt INT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','RELEASED','EXPIRED')),
    acquired_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS p3_leases_owner_idx ON p3_leases(lease_owner, status);
CREATE INDEX IF NOT EXISTS p3_leases_until_idx ON p3_leases(status, lease_until);
CREATE INDEX IF NOT EXISTS p3_leases_node_idx ON p3_leases(owner_node_id, status);

CREATE TABLE IF NOT EXISTS p3_checkpoints (
    checkpoint_id UUID PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES p3_tasks(task_id) ON DELETE RESTRICT,
    workflow_id TEXT NOT NULL,
    checkpoint_version INT NOT NULL CHECK (checkpoint_version > 0),
    executor_type TEXT NOT NULL,
    executor_version TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    state_digest TEXT NOT NULL,
    fencing_token BIGINT NOT NULL,
    lease_id UUID NOT NULL,
    source_node_id TEXT NOT NULL,
    resume_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (task_id, checkpoint_version),
    UNIQUE (task_id, checkpoint_id)
);
CREATE INDEX IF NOT EXISTS p3_checkpoints_task_idx ON p3_checkpoints(task_id, checkpoint_version DESC);

CREATE TABLE IF NOT EXISTS p3_checkpoint_blobs (
    checkpoint_id UUID PRIMARY KEY REFERENCES p3_checkpoints(checkpoint_id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS p3_results (
    task_id TEXT PRIMARY KEY REFERENCES p3_tasks(task_id) ON DELETE RESTRICT,
    workflow_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    lease_id UUID NOT NULL,
    lease_generation BIGINT NOT NULL,
    fencing_token BIGINT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    input_digest TEXT NOT NULL,
    output_digest TEXT NOT NULL,
    output_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Final side-effect boundary: an external-effect adapter may only commit after
-- this ledger insert passes the DB fence trigger (current authoritative lease,
-- matching fencing token/lease_id/owner and DB-clock lease not expired).
CREATE TABLE IF NOT EXISTS p3_side_effect_ledger (
    effect_id UUID PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    lease_id UUID NOT NULL,
    lease_owner TEXT NOT NULL,
    owner_node_id TEXT NOT NULL,
    lease_generation BIGINT NOT NULL,
    fencing_token BIGINT NOT NULL,
    effect_type TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    committed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS p3_effect_task_idx ON p3_side_effect_ledger(task_id);

CREATE TABLE IF NOT EXISTS p3_events (
    seq BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    workflow_id TEXT,
    task_id TEXT,
    event_type TEXT NOT NULL,
    lease_id UUID,
    lease_owner TEXT,
    node_id TEXT,
    fencing_token BIGINT,
    lease_generation BIGINT,
    state_version BIGINT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS p3_events_task_idx ON p3_events(task_id, seq);
CREATE INDEX IF NOT EXISTS p3_events_wf_idx ON p3_events(workflow_id, seq);

-- Rejections are recorded in a fresh transaction after the fenced transaction
-- rolls back, so stale/old-token attempts remain observable evidence.
CREATE TABLE IF NOT EXISTS p3_rejections (
    seq BIGSERIAL PRIMARY KEY,
    rejection_id UUID NOT NULL UNIQUE,
    task_id TEXT,
    operation TEXT NOT NULL,
    lease_owner TEXT,
    owner_node_id TEXT,
    lease_id UUID,
    fencing_token BIGINT,
    lease_generation BIGINT,
    reason TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS p3_outbox (
    event_id UUID PRIMARY KEY,
    publisher TEXT NOT NULL,
    subject TEXT NOT NULL,
    envelope_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    published_at TIMESTAMPTZ,
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS p3_workflow_results (
    workflow_id TEXT PRIMARY KEY REFERENCES p3_workflows(workflow_id) ON DELETE RESTRICT,
    status TEXT NOT NULL,
    task_count INT NOT NULL,
    succeeded_count INT NOT NULL,
    failed_count INT NOT NULL,
    cancelled_count INT NOT NULL,
    aggregate_digest TEXT NOT NULL,
    summary_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- ---------------------------------------------------------------- guards ---
CREATE OR REPLACE FUNCTION p3_task_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.fencing_token < OLD.fencing_token THEN
        RAISE EXCEPTION 'p3 fencing token regression on task %: % -> %', OLD.task_id, OLD.fencing_token, NEW.fencing_token USING ERRCODE='P0001';
    END IF;
    IF NEW.lease_generation < OLD.lease_generation THEN
        RAISE EXCEPTION 'p3 lease_generation regression on task %', OLD.task_id USING ERRCODE='P0001';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status='PENDING'  AND NEW.status IN ('LEASED','FAILED','CANCELLED')) OR
            (OLD.status='LEASED'   AND NEW.status IN ('RUNNING','FAILED','CANCELLED')) OR
            (OLD.status='RUNNING'  AND NEW.status IN ('SUCCEEDED','FAILED','CANCELLED','LEASED')) OR
            (OLD.status='SUCCEEDED' OR OLD.status='FAILED' OR OLD.status='CANCELLED')
        ) THEN
            RAISE EXCEPTION 'p3 illegal task transition % -> % for %', OLD.status, NEW.status, OLD.task_id USING ERRCODE='P0001';
        END IF;
        IF OLD.status IN ('SUCCEEDED','FAILED','CANCELLED') THEN
            RAISE EXCEPTION 'p3 terminal task % cannot transition', OLD.task_id USING ERRCODE='P0001';
        END IF;
        IF NEW.state_version <= OLD.state_version THEN
            RAISE EXCEPTION 'p3 task % status change requires state_version increase', OLD.task_id USING ERRCODE='P0001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_tasks_guard ON p3_tasks;
CREATE TRIGGER p3_tasks_guard BEFORE UPDATE ON p3_tasks FOR EACH ROW EXECUTE FUNCTION p3_task_guard();

CREATE OR REPLACE FUNCTION p3_workflow_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF OLD.status <> 'RUNNING' OR NEW.status NOT IN ('SUCCEEDED','FAILED','CANCELLED') THEN
            RAISE EXCEPTION 'p3 illegal workflow transition % -> % for %', OLD.status, NEW.status, OLD.workflow_id USING ERRCODE='P0001';
        END IF;
        IF NEW.state_version <= OLD.state_version THEN
            RAISE EXCEPTION 'p3 workflow % needs state_version increase', OLD.workflow_id USING ERRCODE='P0001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_workflows_guard ON p3_workflows;
CREATE TRIGGER p3_workflows_guard BEFORE UPDATE ON p3_workflows FOR EACH ROW EXECUTE FUNCTION p3_workflow_guard();

CREATE OR REPLACE FUNCTION p3_lease_guard() RETURNS trigger AS $$
DECLARE
    t p3_tasks%ROWTYPE;
BEGIN
    SELECT * INTO t FROM p3_tasks WHERE task_id = NEW.task_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'p3 lease for missing task %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF NEW.fencing_token <> t.fencing_token OR NEW.lease_generation <> t.lease_generation THEN
        RAISE EXCEPTION 'p3 lease fence mismatch for %: lease token/gen %/% != task %/%', NEW.task_id, NEW.fencing_token, NEW.lease_generation, t.fencing_token, t.lease_generation USING ERRCODE='P0001';
    END IF;
    IF NEW.lease_until <= NEW.acquired_at THEN
        RAISE EXCEPTION 'p3 lease for % has non-positive ttl', NEW.task_id USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_leases_guard ON p3_leases;
CREATE TRIGGER p3_leases_guard BEFORE INSERT OR UPDATE ON p3_leases FOR EACH ROW EXECUTE FUNCTION p3_lease_guard();

CREATE OR REPLACE FUNCTION p3_checkpoint_guard() RETURNS trigger AS $$
DECLARE
    t p3_tasks%ROWTYPE;
    l p3_leases%ROWTYPE;
BEGIN
    SELECT * INTO t FROM p3_tasks WHERE task_id = NEW.task_id FOR UPDATE;
    SELECT * INTO l FROM p3_leases WHERE task_id = NEW.task_id;
    IF t.task_id IS NULL OR l.task_id IS NULL THEN
        RAISE EXCEPTION 'p3 checkpoint without task/lease %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF t.status <> 'RUNNING' THEN
        RAISE EXCEPTION 'p3 checkpoint for non-RUNNING task % status=%', NEW.task_id, t.status USING ERRCODE='P0001';
    END IF;
    IF l.status <> 'ACTIVE' OR l.lease_id <> NEW.lease_id OR l.fencing_token <> NEW.fencing_token OR l.owner_node_id <> NEW.source_node_id THEN
        RAISE EXCEPTION 'p3 checkpoint fence mismatch for %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF l.fencing_token <> t.fencing_token OR l.lease_generation <> t.lease_generation THEN
        RAISE EXCEPTION 'p3 checkpoint fence mismatch with task for %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF clock_timestamp() >= l.lease_until THEN
        RAISE EXCEPTION 'p3 checkpoint after lease expiry for %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF NEW.checkpoint_version <> t.current_checkpoint_version + 1 THEN
        RAISE EXCEPTION 'p3 checkpoint version % is not next after % for %', NEW.checkpoint_version, t.current_checkpoint_version, NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF NEW.input_digest <> t.input_digest OR NEW.workflow_id <> t.workflow_id THEN
        RAISE EXCEPTION 'p3 checkpoint input/workflow mismatch for %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_checkpoints_guard ON p3_checkpoints;
CREATE TRIGGER p3_checkpoints_guard BEFORE INSERT ON p3_checkpoints FOR EACH ROW EXECUTE FUNCTION p3_checkpoint_guard();

CREATE OR REPLACE FUNCTION p3_checkpoint_immutable() RETURNS trigger AS $$
DECLARE
    t p3_tasks%ROWTYPE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'p3 checkpoint records are immutable' USING ERRCODE='P0001';
    END IF;
    IF TG_OP = 'DELETE' THEN
        SELECT * INTO t FROM p3_tasks WHERE task_id = OLD.task_id;
        IF t.current_checkpoint_id = OLD.checkpoint_id THEN
            RAISE EXCEPTION 'p3 checkpoint % is referenced by current task state', OLD.checkpoint_id USING ERRCODE='P0001';
        END IF;
        IF EXISTS (SELECT 1 FROM p3_leases WHERE task_id = OLD.task_id AND status = 'ACTIVE') THEN
            RAISE EXCEPTION 'p3 checkpoint % belongs to a task with an active lease', OLD.checkpoint_id USING ERRCODE='P0001';
        END IF;
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_checkpoints_immutable ON p3_checkpoints;
CREATE TRIGGER p3_checkpoints_immutable BEFORE UPDATE OR DELETE ON p3_checkpoints FOR EACH ROW EXECUTE FUNCTION p3_checkpoint_immutable();

CREATE OR REPLACE FUNCTION p3_checkpoint_blob_guard() RETURNS trigger AS $$
DECLARE
    cp p3_checkpoints%ROWTYPE;
BEGIN
    SELECT * INTO cp FROM p3_checkpoints WHERE checkpoint_id = NEW.checkpoint_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'p3 checkpoint blob without metadata %', NEW.checkpoint_id USING ERRCODE='P0001';
    END IF;
    IF NEW.content_sha256 <> cp.state_digest THEN
        RAISE EXCEPTION 'p3 checkpoint blob digest mismatch for %', NEW.checkpoint_id USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_checkpoint_blob_guard ON p3_checkpoint_blobs;
CREATE TRIGGER p3_checkpoint_blob_guard BEFORE INSERT ON p3_checkpoint_blobs FOR EACH ROW EXECUTE FUNCTION p3_checkpoint_blob_guard();

CREATE OR REPLACE FUNCTION p3_result_fence_guard() RETURNS trigger AS $$
DECLARE
    t p3_tasks%ROWTYPE;
    l p3_leases%ROWTYPE;
BEGIN
    SELECT * INTO t FROM p3_tasks WHERE task_id = NEW.task_id FOR UPDATE;
    SELECT * INTO l FROM p3_leases WHERE task_id = NEW.task_id;
    IF t.task_id IS NULL OR l.task_id IS NULL THEN
        RAISE EXCEPTION 'p3_fencing_rejected: result without task/lease %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF t.status <> 'RUNNING' THEN
        RAISE EXCEPTION 'p3_fencing_rejected: result for non-RUNNING task % status=%', NEW.task_id, t.status USING ERRCODE='P0001';
    END IF;
    IF l.status <> 'ACTIVE' OR l.lease_id <> NEW.lease_id OR l.lease_owner <> NEW.agent_id OR l.owner_node_id <> NEW.node_id OR l.fencing_token <> NEW.fencing_token OR l.lease_generation <> NEW.lease_generation OR t.fencing_token <> NEW.fencing_token OR t.lease_generation <> NEW.lease_generation THEN
        RAISE EXCEPTION 'p3_fencing_rejected: stale result for task % token=% lease=%', NEW.task_id, NEW.fencing_token, NEW.lease_id USING ERRCODE='P0001';
    END IF;
    IF clock_timestamp() >= l.lease_until THEN
        RAISE EXCEPTION 'p3_fencing_rejected: lease expired for task %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF NEW.idempotency_key <> t.idempotency_key OR NEW.input_digest <> t.input_digest OR NEW.workflow_id <> t.workflow_id THEN
        RAISE EXCEPTION 'p3_fencing_rejected: identity/input/workflow mismatch for task %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_results_fence_guard ON p3_results;
CREATE TRIGGER p3_results_fence_guard BEFORE INSERT ON p3_results FOR EACH ROW EXECUTE FUNCTION p3_result_fence_guard();

CREATE OR REPLACE FUNCTION p3_effect_fence_guard() RETURNS trigger AS $$
DECLARE
    t p3_tasks%ROWTYPE;
    l p3_leases%ROWTYPE;
BEGIN
    SELECT * INTO t FROM p3_tasks WHERE task_id = NEW.task_id FOR UPDATE;
    SELECT * INTO l FROM p3_leases WHERE task_id = NEW.task_id;
    IF t.task_id IS NULL OR l.task_id IS NULL THEN
        RAISE EXCEPTION 'p3_fencing_rejected: effect without task/lease %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    IF t.status NOT IN ('LEASED','RUNNING') THEN
        RAISE EXCEPTION 'p3_fencing_rejected: effect for terminal/non-active task % status=%', NEW.task_id, t.status USING ERRCODE='P0001';
    END IF;
    IF l.status <> 'ACTIVE' OR l.lease_id <> NEW.lease_id OR l.lease_owner <> NEW.lease_owner OR l.owner_node_id <> NEW.owner_node_id OR l.fencing_token <> NEW.fencing_token OR l.lease_generation <> NEW.lease_generation OR t.fencing_token <> NEW.fencing_token OR t.lease_generation <> NEW.lease_generation THEN
        RAISE EXCEPTION 'p3_fencing_rejected: stale effect task=% token=% lease=%', NEW.task_id, NEW.fencing_token, NEW.lease_id USING ERRCODE='P0001';
    END IF;
    IF clock_timestamp() >= l.lease_until THEN
        RAISE EXCEPTION 'p3_fencing_rejected: lease expired for effect task %', NEW.task_id USING ERRCODE='P0001';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_effects_fence_guard ON p3_side_effect_ledger;
CREATE TRIGGER p3_effects_fence_guard BEFORE INSERT ON p3_side_effect_ledger FOR EACH ROW EXECUTE FUNCTION p3_effect_fence_guard();

CREATE OR REPLACE FUNCTION p3_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'p3 append-only table % cannot be modified', TG_TABLE_NAME USING ERRCODE='P0001';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS p3_results_append_only ON p3_results;
CREATE TRIGGER p3_results_append_only BEFORE UPDATE OR DELETE ON p3_results FOR EACH ROW EXECUTE FUNCTION p3_append_only();
DROP TRIGGER IF EXISTS p3_effects_append_only ON p3_side_effect_ledger;
CREATE TRIGGER p3_effects_append_only BEFORE UPDATE OR DELETE ON p3_side_effect_ledger FOR EACH ROW EXECUTE FUNCTION p3_append_only();
DROP TRIGGER IF EXISTS p3_events_append_only ON p3_events;
CREATE TRIGGER p3_events_append_only BEFORE UPDATE OR DELETE ON p3_events FOR EACH ROW EXECUTE FUNCTION p3_append_only();
