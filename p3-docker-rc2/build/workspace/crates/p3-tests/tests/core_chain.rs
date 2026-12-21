//! Pure (no database) invariants of the P3 deterministic checkpointable chain.
//!
//! These tests pin the semantics that the store/runtime/verifier rely on:
//! a checkpoint resumed at any step must reproduce `execute_pure` exactly, and
//! any tampered checkpoint state must be rejected by `validate_state`.
//! They need no PostgreSQL and always run.

use p3_core::*;
use serde_json::{json, Value};

fn payloads() -> Vec<(&'static str, Value)> {
    vec![
        ("t-zero", json!({"steps": 0, "base": 7})),
        ("t-one", json!({"steps": 1, "base": 0})),
        ("t-small", json!({"steps": 3, "base": 41})),
        ("t-default-base", json!({"steps": 5})),
        ("t-long", json!({"steps": 17, "base": -9})),
        ("t-max-base", json!({"steps": 4, "base": i64::MAX})),
        (
            "t-faults-ignored",
            json!({"steps": 6, "base": 123, "fault": {"crash_after_load": true}}),
        ),
    ]
}

#[test]
fn execute_pure_is_deterministic_and_matches_manual_chain() {
    for (task_id, payload) in payloads() {
        let a = execute_pure(task_id, &payload);
        let b = execute_pure(task_id, &payload);
        assert_eq!(a, b, "execute_pure must be deterministic for {task_id}");

        let mut state = initial_state(task_id, &payload);
        let steps = task_steps(&payload);
        for _ in 0..steps {
            state = advance(task_id, &payload, &state);
        }
        assert_eq!(
            state,
            run_from(task_id, &payload, initial_state(task_id, &payload))
        );
        assert_eq!(final_output(task_id, &payload, &state), a);
    }
}

#[test]
fn checkpoint_resume_at_every_step_matches_execute_pure() {
    for (task_id, payload) in payloads() {
        let full = execute_pure(task_id, &payload);
        let steps = task_steps(&payload);
        let mut state = initial_state(task_id, &payload);
        for k in 0..=steps {
            assert_eq!(state.step, k, "state step should equal {k}");
            // The checkpoint state at step k must validate exactly.
            validate_state(task_id, &payload, &state)
                .unwrap_or_else(|e| panic!("valid checkpoint step {k} rejected for {task_id}: {e}"));
            // Resume from k must equal the from-scratch pure execution.
            let resumed = final_output(task_id, &payload, &run_from(task_id, &payload, state.clone()));
            assert_eq!(resumed, full, "resume from step {k} differed for {task_id}");
            assert_eq!(output_digest(&resumed), output_digest(&full));
            if k < steps {
                state = advance(task_id, &payload, &state);
            }
        }
    }
}

#[test]
fn resume_from_completed_state_is_a_noop() {
    for (task_id, payload) in payloads() {
        let steps = task_steps(&payload);
        let state = run_from(task_id, &payload, initial_state(task_id, &payload));
        assert_eq!(state.step, steps);
        let again = run_from(task_id, &payload, state.clone());
        assert_eq!(again, state, "run_from on a completed state must be a no-op");
        validate_state(task_id, &payload, &state).unwrap();
    }
}

#[test]
fn validate_state_rejects_tampered_value_step_or_range() {
    for (task_id, payload) in payloads() {
        let steps = task_steps(&payload);
        let mut state = initial_state(task_id, &payload);
        for k in 0..=steps {
            let bad_value = ChainState {
                step: state.step,
                value: state.value.wrapping_add(1),
            };
            let err = validate_state(task_id, &payload, &bad_value)
                .expect_err("tampered checkpoint value must be rejected");
            assert!(err.contains("value mismatch"), "unexpected error: {err}");

            let bad_step = ChainState {
                step: state.step.saturating_add(1).min(steps),
                value: state.value,
            };
            if bad_step.step != state.step {
                assert!(
                    validate_state(task_id, &payload, &bad_step).is_err(),
                    "tampered checkpoint step must be rejected for {task_id}"
                );
            }
            if k < steps {
                state = advance(task_id, &payload, &state);
            }
        }
        // Step beyond the task length is always rejected.
        let too_far = ChainState {
            step: steps + 1,
            value: state.value,
        };
        let err = validate_state(task_id, &payload, &too_far).expect_err("step > steps rejected");
        assert!(err.contains("exceeds"), "unexpected error: {err}");
    }
}

#[test]
fn state_from_json_roundtrip_and_malformed_rejection() {
    let state = ChainState {
        step: 4,
        value: 0xDEAD_BEEF_CAFE_F00D,
    };
    let v = state_json(&state);
    assert_eq!(state_from_json(&v).unwrap(), state);
    assert!(state_from_json(&json!({"step": 1})).is_err());
    assert!(state_from_json(&json!({"value": 1})).is_err());
    assert!(state_from_json(&json!({"step": "1", "value": 2})).is_err());
    assert!(state_from_json(&json!({"step": -1, "value": 2})).is_err());
    assert!(state_from_json(&json!({})).is_err());
    assert!(state_from_json(&Value::Null).is_err());
}

#[test]
fn input_and_output_digests_are_canonical_and_sensitive() {
    let a = json!({"steps": 4, "base": 1, "nested": {"b": 2, "a": [1, {"z": true, "y": null}]}});
    let b = json!({"nested": {"a": [1, {"y": null, "z": true}], "b": 2}, "base": 1, "steps": 4});
    assert_eq!(
        input_digest(&a),
        input_digest(&b),
        "key order must not affect digest"
    );
    assert_eq!(input_digest(&a).len(), 64);

    let c = json!({"steps": 4, "base": 2, "nested": {"b": 2, "a": [1, {"z": true, "y": null}]}});
    assert_ne!(
        input_digest(&a),
        input_digest(&c),
        "payload change must change input digest"
    );

    // Array order is significant.
    let d1 = json!({"x": [1, 2]});
    let d2 = json!({"x": [2, 1]});
    assert_ne!(input_digest(&d1), input_digest(&d2));

    let out = execute_pure("digest-task", &json!({"steps": 3, "base": 5}));
    assert_eq!(output_digest(&out), sha256_value(&out));
    assert_eq!(output_digest(&out), output_digest(&out.clone()));
    assert_eq!(sha256_hex(canonical_json(&out).as_bytes()), output_digest(&out));

    // Output digest is sensitive to every output field.
    let mut tampered = out.clone();
    tampered["value"] = json!(out["value"].as_u64().unwrap().wrapping_add(1));
    assert_ne!(output_digest(&out), output_digest(&tampered));
    let mut tampered = out.clone();
    tampered["task_id"] = json!("other-task");
    assert_ne!(output_digest(&out), output_digest(&tampered));
}

#[test]
fn output_shape_is_stable_and_carries_identity() {
    for (task_id, payload) in payloads() {
        let out = execute_pure(task_id, &payload);
        let obj = out.as_object().expect("output is a JSON object");
        assert_eq!(obj["executor_type"], json!(EXECUTOR_TYPE));
        assert_eq!(obj["executor_version"], json!(EXECUTOR_VERSION));
        assert_eq!(obj["task_id"], json!(task_id));
        assert_eq!(obj["steps"], json!(task_steps(&payload)));
        assert_eq!(obj["input_digest"], json!(input_digest(&payload)));
        assert_eq!(
            obj["value"],
            json!(run_from(task_id, &payload, initial_state(task_id, &payload)).value)
        );
        assert_eq!(obj.len(), 6, "unexpected extra output fields: {obj:?}");
    }
}

#[test]
fn zero_step_task_output_equals_initial_state_value() {
    let payload = json!({"steps": 0, "base": 12345});
    let out = execute_pure("zero", &payload);
    assert_eq!(out["value"], json!(12345));
    assert_eq!(out["steps"], json!(0));
    // Resuming from step 0 does not advance.
    assert_eq!(
        run_from("zero", &payload, initial_state("zero", &payload)),
        initial_state("zero", &payload)
    );
}

#[test]
fn payload_parsing_defaults_and_bounds() {
    assert_eq!(task_steps(&json!({})), 4);
    assert_eq!(task_steps(&json!({"steps": 100_000})), 10_000);
    assert_eq!(task_steps(&json!({"steps": -3})), 4);
    assert_eq!(task_step_delay_ms(&json!({})), DEFAULT_STEP_DELAY_MS);
    assert_eq!(task_step_delay_ms(&json!({"step_delay_ms": 999_999})), 60_000);
    assert_eq!(task_step_delay_ms(&json!({"step_delay_ms": 0})), 0);

    // Explicit base wins; missing base is a deterministic function of task id.
    assert_eq!(task_base("t", &json!({"base": 9})), 9);
    let auto_a = task_base("task-auto", &json!({}));
    let auto_b = task_base("task-auto", &json!({}));
    assert_eq!(auto_a, auto_b);
    assert_ne!(auto_a, task_base("task-other", &json!({})));
}

#[test]
fn task_status_transition_table_is_bounded_and_terminal_is_final() {
    use TaskStatus::*;
    let legal = [
        (Pending, Leased),
        (Pending, Failed),
        (Pending, Cancelled),
        (Leased, Running),
        (Leased, Failed),
        (Leased, Cancelled),
        (Running, Succeeded),
        (Running, Failed),
        (Running, Cancelled),
        (Running, Leased),
    ];
    for old in TaskStatus::ALL {
        for new in TaskStatus::ALL {
            let expected = legal.contains(&(old, new));
            assert_eq!(old.can_transition(new), expected, "{old} -> {new}");
            assert_eq!(old.allowed_next().contains(&new), expected, "{old} -> {new}");
        }
        if old.is_terminal() {
            assert!(old.allowed_next().is_empty());
            for new in TaskStatus::ALL {
                assert!(!old.can_transition(new));
            }
        }
    }
    for st in TaskStatus::ALL {
        assert_eq!(st.as_str().parse::<TaskStatus>().unwrap(), st);
        assert_eq!(st.to_string(), st.as_str());
    }
    assert!("BOGUS".parse::<TaskStatus>().is_err());
    assert!(SUPPORTED_EXECUTOR_VERSIONS.contains(&EXECUTOR_VERSION));
    assert!(!SUPPORTED_EXECUTOR_VERSIONS.contains(&"2.0"));
}
