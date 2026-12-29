use super::*;
use crate::redact::redact_json_string_secrets;

#[test]
fn secret_redaction_scrubs_urls_short_passwords_args_and_webhook_bodies() {
    let mut env = BTreeMap::new();
    env.insert(
        "DATABASE_URL".into(),
        "postgres://admin:SuperSecret123!@db:5432/prod".into(),
    );
    env.insert("REDIS_URL".into(), "redis://:mysecret@redis:6379".into());
    env.insert("PGPASSWORD".into(), "shortpw".into());
    env.insert("STRIPE_KEY".into(), "sk_live_abc123".into());
    env.insert("POSTGRES_PASSWORD".into(), "dev".into());
    env.insert("POSTGRES_HOST_AUTH_METHOD".into(), "trust".into());

    let redacted = redact_env_map(&env);
    assert_eq!(
        redacted.get("DATABASE_URL").unwrap(),
        "postgres://admin:<REDACTED>@db:5432/prod"
    );
    assert_eq!(
        redacted.get("REDIS_URL").unwrap(),
        "redis://:<REDACTED>@redis:6379"
    );
    assert_eq!(redacted.get("PGPASSWORD").unwrap(), "<REDACTED>");
    assert_eq!(redacted.get("STRIPE_KEY").unwrap(), "<REDACTED>");
    // Safe local dev fixtures preserved for zero-friction replay
    assert_eq!(redacted.get("POSTGRES_PASSWORD").unwrap(), "dev");
    assert_eq!(redacted.get("POSTGRES_HOST_AUTH_METHOD").unwrap(), "trust");

    let args = redact_args_vec(&[
        "--api-key=sk-live-999".into(),
        "--password".into(),
        "hunter2".into(),
        "--requirepass".into(),
        "redis_super_secret".into(),
        "-H".into(),
        "Authorization: Bearer tok_live_987654".into(),
        "--dsn".into(),
        "host=db user=app password=libpq_pw dbname=prod".into(),
        "--conn".into(),
        "host=db user=app password=libpq_pw dbname=prod".into(),
        "--url".into(),
        "postgres://app@db/?sslmode=require&password=query_pw".into(),
        "--peers".into(),
        "postgres://u1:pw1@h1/d1,postgres://u2:pw2@h2/d2".into(),
        "--addr".into(),
        "0.0.0.0:8080".into(),
    ]);
    assert_eq!(
        args,
        vec![
            "--api-key=<REDACTED>",
            "--password",
            "<REDACTED>",
            "--requirepass",
            "<REDACTED>",
            "-H",
            "Authorization: Bearer <REDACTED>",
            "--dsn",
            "<REDACTED>",
            "--conn",
            "host=db user=app password=<REDACTED> dbname=prod",
            "--url",
            "postgres://app@db/?sslmode=require&password=<REDACTED>",
            "--peers",
            "postgres://u1:<REDACTED>@h1/d1,postgres://u2:<REDACTED>@h2/d2",
            "--addr",
            "0.0.0.0:8080"
        ]
    );

    let wh = HttpWebhookWorkloadSpec {
        mutate: "POST /v1/webhooks?api_key=sk-live-query&id={{event_id}}".into(),
        body: r#"{"event_id":"{{event_id}}","api_key":"sk-live-xyz","seq":{{seq}}}"#.into(),
        ..Default::default()
    };
    let wh_r = redact_webhook_for_seed(&wh, &Redactor::default());
    assert!(!wh_r.body.contains("sk-live-xyz"));
    assert!(wh_r.body.contains("{{event_id}}"));
    assert!(wh_r.body.contains("{{seq}}"));
    assert!(!wh_r.mutate.contains("sk-live-query"));
    assert!(wh_r.mutate.contains("api_key=<REDACTED>"));
    assert!(wh_r.mutate.contains("id={{event_id}}"));

    // Fuzz headers & query-string secrets MUST be redacted in saved bug.seed (HIGH-2)
    let mut fuzz_hdrs = BTreeMap::new();
    fuzz_hdrs.insert("Authorization".into(), "Bearer sk_live_fuzz_secret_999".into());
    fuzz_hdrs.insert("X-Custom-Header".into(), "ok-value".into());
    let fuzz_spec = crate::http_stateful::HttpStatefulFuzzSpec {
        path_template: "/kv/{{key}}?api_key=sk_live_query_fuzz".into(),
        headers: fuzz_hdrs,
        ..Default::default()
    };
    let fuzz_redactor = Redactor::default();
    let fuzz_r = redact_fuzz_for_seed(&fuzz_spec, &fuzz_redactor);
    assert_eq!(
        fuzz_r.headers.get("Authorization").unwrap(),
        "Bearer <REDACTED>"
    );
    assert!(!fuzz_r
        .headers
        .get("Authorization")
        .unwrap()
        .contains("sk_live_fuzz_secret_999"));
    assert_eq!(fuzz_r.headers.get("X-Custom-Header").unwrap(), "ok-value");
    assert!(!fuzz_r.path_template.contains("sk_live_query_fuzz"));
    assert!(fuzz_r.path_template.contains("api_key=<REDACTED>"));
    assert!(fuzz_r.path_template.contains("{{key}}"));

    // Generic JSON string redaction (used for cluster & generic packs)
    let cfg_redacted = redact_json_string_secrets(
        r#"{"dsn":"postgres://admin:topsecret@db/app","api_token":"tok_abc","url":"https://a:b@x,https://c:d@y"}"#,
    );
    assert!(!cfg_redacted.contains("topsecret"));
    assert!(!cfg_redacted.contains("tok_abc"));
    assert!(!cfg_redacted.contains(":b@"));
    assert!(!cfg_redacted.contains(":d@"));

    // Reason truncation caps verbose HTTP error bodies to <= 120 bytes
    let long_reason = format!("HTTP 500: {}", "x".repeat(400));
    let capped = cap_outcome_reason(&long_reason);
    assert!(capped.len() <= 120);
    assert!(capped.ends_with("..."));
}

#[test]
fn sqlite_path_translation_uses_longest_prefix_with_slash_boundary() {
    let svc = HttpServiceSpec {
        name: "app".into(),
        tools_img: String::new(),
        tools_sha256: None,
        program: "python3".into(),
        args: Vec::new(),
        env: BTreeMap::new(),
        port: Some(8080),
        health: Some("GET /healthz".into()),
        oneshot: false,
        memory_mb: 512,
        vcpus: 1,
        sidecars: Vec::new(),
        mocks: Vec::new(),
        erofs_img: Some("/tmp/app.erofs".into()),
        erofs_sha256: None,
        working_dir: "/app".into(),
        user: String::new(),
        data_mounts: vec!["/app/data".into(), "/app/data2".into(), "/mnt".into()],
        ready_cmd: None,
        ready_timeout_ms: None,
        headers: BTreeMap::new(),
        setup_cmd: None,
        monotonic_offset_ms: None,
    };
    // Must NOT match `/app/data` and produce `vol-app-0/2/events.db`!
    assert_eq!(
        translate_sqlite_path_for_guest("/app/data2/events.db", &svc),
        "vol-app-1/events.db"
    );
    // Must pick deeper `/mnt/data` (`vol-app-data`) over shallower `/mnt` (`vol-app-2`)!
    assert_eq!(
        translate_sqlite_path_for_guest("/mnt/data/events.db", &svc),
        "vol-app-data/events.db"
    );
}

#[test]
fn http_failure_signature_persists_torn_4k_and_keep_all_with_backcompat() {
    let legacy_json = r#"{"violation_kinds":["lost_acknowledged_write"],"phase":"barrier_flush_7","failing_barrier_flush":7,"digest_sha256":"abc"}"#;
    let legacy: HttpFailureSignature = serde_json::from_str(legacy_json).unwrap();
    assert!(!legacy.failing_policy_torn_4k);
    assert!(!legacy.failing_policy_keep_all);

    let torn = HttpFailureSignature {
        violation_kinds: vec![ViolationKind::IntegrityCorruption],
        phase: "barrier_flush_11".into(),
        failing_barrier_flush: Some(11),
        failing_policy_torn_4k: true,
        failing_policy_keep_all: false,
        digest_sha256: "def".into(),
        barrier_anchor: None,
    };
    let encoded = serde_json::to_string(&torn).unwrap();
    assert!(encoded.contains("\"failing_policy_torn_4k\":true"));
    assert!(!encoded.contains("failing_policy_keep_all"));
    let decoded: HttpFailureSignature = serde_json::from_str(&encoded).unwrap();
    assert!(decoded.failing_policy_torn_4k);
    assert!(!decoded.failing_policy_keep_all);
}

#[test]
fn byo_causal_target_and_sealed_canary_and_scripts_hash_lock() {
    // 1. CausalTarget::Byo parsing
    assert_eq!(parse_op_marker_id("byo_op:3"), CausalTarget::Byo(3));
    assert_eq!(
        parse_op_marker_id("after_byo_op:3"),
        CausalTarget::AfterByo(3)
    );

    // 2. Sealed TrialVerdict rejects TAUTOLOGICAL_VERIFY_CMD & RECEIPT_NOT_READ
    let base_cov = CoverageProof {
        ops_attempted: 4,
        ops_committed: 4,
        nbd_writes_workload: 12,
        barriers_captured: 2,
        barriers_evaluated: 2,
        crash_states_evaluated: 3,
        canary_expected: true,
        canary_passed: false,
        receipt_read_verified: true,
        ..Default::default()
    };
    let reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        min_nbd_writes: 1,
        min_barriers: 1,
        require_crash_states_evaluated: true,
        require_canary_passed: true,
        require_receipt_read: true,
        ..Default::default()
    };
    let (v_taut, p1) = TrialVerdict::finalize(
        "byo-svc",
        VmAccel::Kvm,
        FsType::Ext4,
        500,
        Some("blank_disk_canary".into()),
        vec![],
        None,
        base_cov.clone(),
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    assert!(p1.is_none());
    assert_eq!(v_taut.exit_code, 3);
    assert!(v_taut
        .inconclusive_reason
        .as_deref()
        .unwrap_or("")
        .contains("TAUTOLOGICAL_VERIFY_CMD"));

    let mut unread_cov = base_cov;
    unread_cov.canary_passed = true;
    unread_cov.receipt_read_verified = false;
    let (v_unread, p2) = TrialVerdict::finalize(
        "byo-svc",
        VmAccel::Kvm,
        FsType::Ext4,
        500,
        Some("byo_sweep".into()),
        vec![],
        None,
        unread_cov,
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    assert!(p2.is_none());
    assert_eq!(v_unread.exit_code, 3);
    assert!(v_unread
        .inconclusive_reason
        .as_deref()
        .unwrap_or("")
        .contains("RECEIPT_NOT_READ"));

    // 3. HttpServiceSeed::compute_workload_sha256 locks byo_scripts_sha256 & oneshot
    let mut seed = HttpServiceSeed {
        schema_version: SCHEMA_VERSION,
        kind: "http_service_seed".into(),
        nemesis_version: "0.4.0".into(),
        service: HttpServiceSpec {
            name: "cli-db".into(),
            tools_img: "tools.img".into(),
            tools_sha256: Some("a".repeat(64)),
            program: String::new(),
            args: vec![],
            env: BTreeMap::new(),
            port: None,
            health: None,
            oneshot: true,
            memory_mb: 256,
            vcpus: 1,
            sidecars: vec![],
            mocks: vec![],
            erofs_img: None,
            erofs_sha256: None,
            working_dir: String::new(),
            user: String::new(),
            data_mounts: vec![],
            ready_cmd: None,
            ready_timeout_ms: None,
            headers: BTreeMap::new(),
            setup_cmd: None,
            monotonic_offset_ms: None,
        },
        workload: HttpLedgerWorkloadSpec::default(),
        webhook: None,
        byo: Some(ByoWorkloadSpec {
            workload_cmd: vec!["/mnt/tools/scripts/workload.sh".into()],
            verify_cmd: vec!["/mnt/tools/scripts/verify.sh".into()],
            exec_in: "guest".into(),
            scripts_dir: Some("./scripts".into()),
            min_receipts: 1,
            min_nbd_writes: 1,
            min_barriers: 1,
            pre_crash_verify: true,
            workload_timeout_ms: 30_000,
            verify_timeout_ms: 15_000,
            env: BTreeMap::new(),
        }),
        fuzz: None,
        byo_scripts_sha256: Some("1".repeat(64)),
        faults: HttpFaultsSpec::default(),
        properties: None,
        sqlite_integrity_check: None,
        accel: VmAccel::Kvm,
        base_disk_sha256: "b".repeat(64),
        expected_failure: HttpFailureSignature {
            violation_kinds: vec![ViolationKind::VerifyCmdFailed],
            phase: "post_workload_cut".into(),
            failing_barrier_flush: None,
            failing_policy_torn_4k: false,
            failing_policy_keep_all: false,
            digest_sha256: "c".repeat(64),
            barrier_anchor: None,
        },
        post_crash_replay_key: None,
        exact_disk_patch_file: None,
        exact_disk_attempts: vec![],
        exact_disk_webhook_attempts: vec![],
        exact_disk_fuzz_history: vec![],
        exact_disk_byo_receipts: vec![],
        exact_disk_byo_ambiguous: vec![],
        exact_disk_mock_effects: vec![],
        needs_env: vec![],
        fs_type: FsType::Ext4,
        config_sha256: None,
        workload_sha256: None,
        live_committed_count: Some(3),
    };
    let h1 = seed.compute_workload_sha256().unwrap();
    seed.workload_sha256 = Some(h1);
    assert!(seed.validate_workload_hash().is_ok());
    seed.byo_scripts_sha256 = Some("2".repeat(64));
    assert!(seed.validate_workload_hash().is_err());

    // Tamper-locking multi-vCPU seeds: downgrading vcpus=4 -> vcpus=1 MUST invalidate hash!
    seed.byo_scripts_sha256 = Some("1".repeat(64));
    seed.service.vcpus = 4;
    let h4 = seed.compute_workload_sha256().unwrap();
    seed.workload_sha256 = Some(h4);
    assert!(seed.validate_workload_hash().is_ok());
    seed.service.vcpus = 1;
    assert!(
        seed.validate_workload_hash().is_err(),
        "downgrading vcpus from 4 to 1 must fail workload_sha256 anti-cheat validation"
    );
}

#[test]
fn mock_side_effect_oracle_catches_duplicate_orphan_phantom_and_anti_vacuity() {
    use nemesis_protocol::{MockCallMatcher, MockFaultSpec, MockRuleSpec};
    let spec = MockServerSpec {
        name: "billing".into(),
        port: 0,
        hosts: vec!["api.stripe.com".into()],
        side_effect: true,
        dedup_by_effect_id: true,
        effect_id_header: Some("Idempotency-Key".into()),
        effect_id_json: None,
        default_status: 404,
        max_effects_per_op: None,
        rules: vec![MockRuleSpec {
            id: "drop1".into(),
            method: "POST".into(),
            path: "/v1/charges".into(),
            headers: BTreeMap::new(),
            json_match: BTreeMap::new(),
            on_call: MockCallMatcher::First,
            status: 200,
            response_headers: BTreeMap::new(),
            body: "{}".into(),
            sse_chunks: vec![],
            commit_before_fault: true,
            fault: MockFaultSpec::DropAfterBytes { bytes: 8 },
        }],
    };
    let rec = |seq: u64, eid: Option<&str>, committed: bool, dedup_hit: bool, marker: &str| {
        MockEffectRecord {
            seq,
            mock: "billing".into(),
            rule_id: "drop1".into(),
            method: "POST".into(),
            path: "/v1/charges".into(),
            effect_id: eid.map(str::to_string),
            dedup_hit,
            committed,
            status: 200,
            fault_fired: seq == 1,
            marker_id: Some(marker.into()),
            hb_unsynced: false,
        }
    };

    // 1. Clean idempotent retry (dedup_hit=true, committed=false) + matching DB -> 0 violations
    let ext_clean = vec![
        rec(1, Some("k1"), true, false, "op0"),
        rec(2, Some("k1"), false, true, "op0"),
    ];
    let db_clean = vec![DbCommittedEffect {
        mock: "billing".into(),
        effect_id: "k1".into(),
    }];
    assert!(evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_clean,
        Some(&db_clean),
        1,
        "post_workload_cut",
    )
    .is_empty());

    // 2. Duplicate named effect -> ExternalSideEffectDivergence
    let ext_dup = vec![
        rec(1, Some("k1"), true, false, "op0"),
        rec(2, Some("k1"), true, false, "op0"),
    ];
    let v_dup = evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_dup,
        Some(&db_clean),
        2,
        "post_workload_cut",
    );
    assert!(v_dup
        .iter()
        .any(|v| v.kind == ViolationKind::ExternalSideEffectDivergence
            && v.message.contains("duplicate")));

    // 3. Orphan (`commit_before_fault` + crash before DB commit -> missing from DB)
    let v_orphan = evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_clean,
        Some(&[]),
        1,
        "post_workload_cut",
    );
    assert!(v_orphan
        .iter()
        .any(|v| v.kind == ViolationKind::ExternalSideEffectDivergence
            && v.message.contains("orphan")));

    // 4. Phantom (recorded in DB, never committed externally)
    let db_phantom = vec![
        DbCommittedEffect {
            mock: "billing".into(),
            effect_id: "k1".into(),
        },
        DbCommittedEffect {
            mock: "billing".into(),
            effect_id: "k_ghost".into(),
        },
    ];
    let v_ph = evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_clean,
        Some(&db_phantom),
        2,
        "post_workload_cut",
    );
    assert!(v_ph
        .iter()
        .any(|v| v.kind == ViolationKind::ExternalSideEffectDivergence
            && v.message.contains("phantom")));

    // 4b. Multi-call-per-op NAMED effects (e.g. create + confirm) MUST pass cleanly (`P0-4`)!
    let ext_multi_named = vec![
        rec(1, Some("k1_create"), true, false, "op0"),
        rec(2, Some("k1_confirm"), true, false, "op0"),
    ];
    let db_multi_named = vec![
        DbCommittedEffect {
            mock: "billing".into(),
            effect_id: "k1_create".into(),
        },
        DbCommittedEffect {
            mock: "billing".into(),
            effect_id: "k1_confirm".into(),
        },
    ];
    assert!(evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_multi_named,
        Some(&db_multi_named),
        1,
        "post_workload_cut",
    )
    .is_empty());

    // 4c. Excess ANONYMOUS effects (`effect_id == None`) still fail (`P0-4`)!
    let ext_anon_dup = vec![
        rec(1, None, true, false, "op0"),
        rec(2, None, true, false, "op0"),
    ];
    let v_anon = evaluate_side_effect_divergence(
        std::slice::from_ref(&spec),
        &ext_anon_dup,
        None,
        1,
        "post_workload_cut",
    );
    assert!(v_anon
        .iter()
        .any(|v| v.kind == ViolationKind::ExternalSideEffectDivergence
            && v.message.contains("anonymous")));

    // 5. Marker slicing keeps only effects at or before barrier marker & flags unstamped (`P0-3`)
    let order = vec!["op0".into(), "op1".into()];
    let both = vec![
        rec(1, Some("k1"), true, false, "op0"),
        rec(2, Some("k2"), true, false, "op1"),
    ];
    let (sliced, unsynced) = slice_effects_at_marker(&both, Some("op0"), &order);
    assert!(!unsynced);
    assert_eq!(sliced.len(), 1);
    assert_eq!(sliced[0].effect_id.as_deref(), Some("k1"));

    // Unstamped record in `slice_effects_at_cut` MUST flag `has_unsynced = true`, NOT silently include!
    let mut seqs = BTreeMap::new();
    seqs.insert(("billing".to_string(), 1u64), 10u64);
    let (cut_s, cut_unsynced) = slice_effects_at_cut(&both, &seqs, 15, Some("op0"), &order);
    assert!(cut_unsynced);
    assert_eq!(cut_s.len(), 1);

    // 5b. CSPRNG phantom canary (`P0-1`) replaces 1 receipt, preserves count, varies across runs
    let rcpts = vec![
        ByoReceipt {
            id: "item_1".into(),
            payload: "v1".into(),
            trace_before: 1,
            trace_seq: 2,
            op_ordinal: 0,
        },
        ByoReceipt {
            id: "item_2".into(),
            payload: "v2".into(),
            trace_before: 3,
            trace_seq: 4,
            op_ordinal: 1,
        },
    ];
    let p_a = build_phantom_receipt_content(&rcpts);
    let p_b = build_phantom_receipt_content(&rcpts);
    assert_eq!(p_a.lines().count(), rcpts.len());
    assert_ne!(p_a, format_byo_receipts(&rcpts));
    assert!(!p_a.contains("nemesis-phantom-canary-deadbeef"));
    assert_ne!(p_a, p_b);

    // 5c. Candidate dedup key distinguishes mock effects & ambiguous IDs (`P1-9`)
    let dk1 = candidate_dedup_key("same_disk", &rcpts, &[], &both[..1]);
    let dk2 = candidate_dedup_key("same_disk", &rcpts, &[], &both);
    assert_ne!(dk1, dk2);

    // 6. Anti-vacuity sealed verdict blocks MOCK_UNUSED, MOCK_FAULT_NEVER_FIRED, MOCK_LOG_OVERFLOW
    let base_cov = CoverageProof {
        ops_attempted: 2,
        ops_committed: 2,
        nbd_writes_workload: 10,
        barriers_captured: 2,
        barriers_evaluated: 2,
        crash_states_evaluated: 2,
        canary_expected: true,
        canary_passed: true,
        receipt_read_verified: true,
        mock_requests_total: 0,
        mock_faults_fired: 0,
        mock_log_dropped: 0,
        ..Default::default()
    };
    let reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        require_mock_exercised: true,
        require_mock_faults_fired: true,
        ..Default::default()
    };
    let (v_unused, _) = TrialVerdict::finalize(
        "m",
        VmAccel::Kvm,
        FsType::Ext4,
        100,
        None,
        vec![],
        None,
        base_cov.clone(),
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    assert_eq!(v_unused.exit_code, 3);
    assert!(v_unused
        .inconclusive_reason
        .as_deref()
        .unwrap_or("")
        .contains("MOCK_UNUSED"));

    let mut no_fault = base_cov.clone();
    no_fault.mock_requests_total = 3;
    let (v_nf, _) = TrialVerdict::finalize(
        "m",
        VmAccel::Kvm,
        FsType::Ext4,
        100,
        None,
        vec![],
        None,
        no_fault,
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    assert_eq!(v_nf.exit_code, 3);
    assert!(v_nf
        .inconclusive_reason
        .as_deref()
        .unwrap_or("")
        .contains("MOCK_FAULT_NEVER_FIRED"));

    let mut overflow = base_cov;
    overflow.mock_requests_total = 4096;
    overflow.mock_faults_fired = 1;
    overflow.mock_log_dropped = 5;
    let (v_ov, _) = TrialVerdict::finalize(
        "m",
        VmAccel::Kvm,
        FsType::Ext4,
        100,
        None,
        vec![],
        None,
        overflow,
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    assert_eq!(v_ov.exit_code, 3);
    assert!(v_ov
        .inconclusive_reason
        .as_deref()
        .unwrap_or("")
        .contains("MOCK_LOG_OVERFLOW"));
}
