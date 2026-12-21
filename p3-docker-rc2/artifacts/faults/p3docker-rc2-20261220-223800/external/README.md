# External evidence references — fault run p3docker-rc2-20261220-223800

These files are **references only**. They were produced outside this fault run (lead container core suite, lead fault-extra, same-host PG/NATS labs + backup/restore, scale/soak, security) or retained from RC.1, and are **not merged into this run's PASS counts**.

| Ref | Kind | Status | checks | Copy | Notes |
|---|---|---|---|---|---|
| EXTERNAL-LEAD-CORE-SUITE | lead_container_core_suite | PASS_EXTERNAL | 52/52 | `external/lead-core-suite/core.json` | Lead container core suite (smoke + multi-scheduler core + renewal + lease/fence probes) |
| EXTERNAL-LAB-NATS-LAB-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 25/25 | `external/labs/pg-nats-lab/nats-lab-summary.json` | nats-lab-summary.json |
| EXTERNAL-LAB-PG-BACKUP-RESTORE-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 6/6 | `external/labs/pg-nats-lab/pg-backup-restore-summary.json` | pg-backup-restore-summary.json |
| EXTERNAL-LAB-PG-ISOLATED-LAB-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 10/10 | `external/labs/pg-nats-lab/pg-isolated-lab-summary.json` | pg-isolated-lab-summary.json |
| EXTERNAL-LEAD-SCALE-SOAK-SCALE | lead_scale_soak | REFERENCE_ONLY | 7/8 | `external/lead-scale-soak/scale.json` | Lead scale 100/300/1000 + short soak (scale.json) |
| EXTERNAL-SECURITY-AUDIT | security_audit | REFERENCE_ONLY | 14/20 | `external/security/summary.json` | RC.2 security audit + Trivy evidence (same runid) |
| EXTERNAL-RC1-CHK01-ANOMALY | rc1_anomaly_retention | RETROSPECTIVE_ANOMALY | — | `external/rc1-chk01-anomaly/summary.json` | RC.1 CHK01 anomaly evidence (harness-partial, retained untouched) |

Caveats:
- **EXTERNAL-LEAD-CORE-SUITE**: Produced by tests/container-suite.ps1 -Phase core under the same official runid/stack; NOT produced by or merged into this fault run's PASS counts.
- **EXTERNAL-LAB-NATS-LAB-SUMMARY**: Same-host PG/NATS local-lab / backup-restore evidence CARRIED FORWARD from RC.1 (identical bytes; same images/configs; NOT re-executed in RC.2), copied into RC.2 artifacts/pg-nats-lab/. Reference only; NOT produced by or merged into this fault run's PASS counts.
- **EXTERNAL-LAB-PG-BACKUP-RESTORE-SUMMARY**: Same-host PG/NATS local-lab / backup-restore evidence CARRIED FORWARD from RC.1 (identical bytes; same images/configs; NOT re-executed in RC.2), copied into RC.2 artifacts/pg-nats-lab/. Reference only; NOT produced by or merged into this fault run's PASS counts.
- **EXTERNAL-LAB-PG-ISOLATED-LAB-SUMMARY**: Same-host PG/NATS local-lab / backup-restore evidence CARRIED FORWARD from RC.1 (identical bytes; same images/configs; NOT re-executed in RC.2), copied into RC.2 artifacts/pg-nats-lab/. Reference only; NOT produced by or merged into this fault run's PASS counts.
- **EXTERNAL-LEAD-SCALE-SOAK-SCALE**: Produced by tests/container-suite.ps1 under the same official runid/stack; short soak, NOT 24h; NOT merged into this fault run's PASS counts. scale=100:100/100 tasks, 100 agents, 2079ms; scale=300:300/300 tasks, 300 agents, 3661ms; scale=1000:1000/1000 tasks, 1000 agents, 10605ms
- **EXTERNAL-SECURITY-AUDIT**: Produced by scripts/security-audit.ps1 under the same runid; see artifacts/security/p3docker-rc2-20261220-223800 and artifacts/security/trivy. NOT merged into this fault run's PASS counts.
- **EXTERNAL-RC1-CHK01-ANOMALY**: Historical RC.1 anomaly evidence, NOT a PASS and not part of RC.2 verification. Retained untouched per RC.2 requirement; NOT in external_evidence PASS list and NOT counted in external_evidence_items.

RC.1 anomaly retention: retained untouched=`True` (checksums ok 111/111); read-only copies under `external/rc1-chk01-anomaly/`. RC.1 was NOT modified.