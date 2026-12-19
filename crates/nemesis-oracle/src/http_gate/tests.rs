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
        port: 8080,
        health: "GET /healthz".into(),
        memory_mb: 512,
        sidecars: Vec::new(),
        erofs_img: Some("/tmp/app.erofs".into()),
        erofs_sha256: None,
        working_dir: "/app".into(),
        user: String::new(),
        data_mounts: vec!["/app/data".into(), "/app/data2".into(), "/mnt".into()],
        ready_cmd: None,
        ready_timeout_ms: None,
        headers: BTreeMap::new(),
        setup_cmd: None,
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
