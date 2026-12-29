use super::*;

/// Cap parallel microVM job count using `min(/proc/meminfo MemAvailable, cgroup v2 available RAM)`
/// so containerized CI pods and laptops never hit OOM-kill / swap thrash.
pub fn cap_jobs_for_memory(requested: usize, memory_mb: u32) -> usize {
    let meminfo_mb = std::fs::read_to_string("/proc/meminfo").ok().and_then(|raw| {
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024);
            }
        }
        None
    });
    let cgroup_mb = (|| -> Option<usize> {
        let max_raw = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
        let max_bytes: usize = max_raw.trim().parse().ok()?;
        let cur_raw = std::fs::read_to_string("/sys/fs/cgroup/memory.current").ok()?;
        let cur_bytes: usize = cur_raw.trim().parse().ok()?;
        Some(max_bytes.saturating_sub(cur_bytes) / (1024 * 1024))
    })();
    let avail_mb = match (meminfo_mb, cgroup_mb) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return requested.max(1),
    };
    let per_vm = (memory_mb as usize).saturating_add(256).max(256);
    let headroom = 1536usize;
    let safe_max = avail_mb.saturating_sub(headroom) / per_vm;
    requested.min(safe_max.max(1)).max(1)
}

pub(crate) fn parse_method_path(spec: &str) -> Result<(String, String)> {
    let trimmed = spec.trim();
    if let Some((m, p)) = trimmed.split_once(' ') {
        Ok((m.trim().to_ascii_uppercase(), p.trim().to_string()))
    } else {
        Ok(("GET".to_string(), trimmed.to_string()))
    }
}

pub(crate) fn render_template(tpl: &str, vars: &[(&str, String)]) -> String {
    let mut out = tpl.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

#[derive(Debug, Deserialize)]
pub(crate) struct GuestHttpResp {
    pub(crate) status: Option<u16>,
    #[serde(default)]
    pub(crate) body: String,
    #[serde(default)]
    pub(crate) attempts: Vec<GuestHttpAttempt>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GuestHttpAttempt {
    pub(crate) status: Option<u16>,
    #[serde(default)]
    pub(crate) body: String,
    #[serde(default)]
    pub(crate) timed_out: bool,
    #[serde(default)]
    pub(crate) error: Option<String>,
}

pub(super) fn parse_balances_json(body: &str) -> Result<BTreeMap<String, i64>> {
    let v: serde_json::Value = serde_json::from_str(body)
        .with_context(|| format!("failed to parse balances JSON: {body:?}"))?;
    let mut out = BTreeMap::new();
    if let Some(obj) = v.get("accounts").and_then(|x| x.as_object()) {
        for (k, val) in obj {
            let bal = val
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("non-integer balance for {k}: {val}"))?;
            out.insert(k.clone(), bal);
        }
        return Ok(out);
    }
    if let Some(arr) = v.as_array().or_else(|| v.get("accounts").and_then(|x| x.as_array())) {
        for item in arr {
            let id = item
                .get("id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing account id in {item}"))?;
            let bal = item
                .get("balance")
                .and_then(|x| x.as_i64())
                .ok_or_else(|| anyhow::anyhow!("missing integer balance in {item}"))?;
            out.insert(id.to_string(), bal);
        }
        return Ok(out);
    }
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if let Some(bal) = val.as_i64() {
                out.insert(k.clone(), bal);
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }
    bail!("unrecognized balances JSON shape: {body:?}")
}

pub(super) fn extract_tx_id(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("id")
        .or_else(|| v.get("tx_id"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

pub(crate) fn classify_http_attempt(att: &GuestHttpAttempt) -> TransferOutcome {
    if att.timed_out || att.error.is_some() {
        return TransferOutcome::Indeterminate {
            reason: att
                .error
                .clone()
                .unwrap_or_else(|| "HTTP timeout".to_string()),
        };
    }
    match att.status {
        Some(200..=299) => TransferOutcome::Committed {
            tx_id: extract_tx_id(&att.body),
        },
        // 408 Request Timeout, 429 Too Many Requests, 499 Client Closed Request can occur
        // after server commit or on overload — classify Indeterminate (0..=1) to prevent FPs!
        Some(408 | 429 | 499) => TransferOutcome::Indeterminate {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(400..=499) => TransferOutcome::Rejected {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(code) => TransferOutcome::Indeterminate {
            reason: format!("HTTP {code}: {}", att.body.trim()),
        },
        None => TransferOutcome::Indeterminate {
            reason: "no HTTP status".to_string(),
        },
    }
}

pub(crate) fn classify_webhook_attempt(att: &GuestHttpAttempt) -> WebhookOutcome {
    if att.timed_out || att.error.is_some() {
        return WebhookOutcome::Indeterminate {
            reason: att
                .error
                .clone()
                .unwrap_or_else(|| "HTTP timeout".to_string()),
        };
    }
    match att.status {
        Some(200..=299) => WebhookOutcome::Committed,
        Some(408 | 429 | 499) => WebhookOutcome::Indeterminate {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(400..=499) => WebhookOutcome::Rejected {
            reason: format!("HTTP {}: {}", att.status.unwrap(), att.body.trim()),
        },
        Some(code) => WebhookOutcome::Indeterminate {
            reason: format!("HTTP {code}: {}", att.body.trim()),
        },
        None => WebhookOutcome::Indeterminate {
            reason: "no HTTP status".to_string(),
        },
    }
}

/// On an explicit retry after a blackhole or duplicate attempt, a `duplicate_statuses` hit
/// (such as `409 Conflict`) confirms the logical event WAS committed!
pub(super) fn classify_webhook_retry_attempt(
    att: &GuestHttpAttempt,
    duplicate_statuses: &[u16],
) -> WebhookOutcome {
    if !att.timed_out && att.error.is_none() {
        if let Some(code) = att.status {
            if duplicate_statuses.contains(&code) {
                return WebhookOutcome::Committed;
            }
        }
    }
    classify_webhook_attempt(att)
}

pub(super) fn sanitize_vol_prefix(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if s.is_empty() {
        s.push_str("svc");
    }
    s
}

pub(crate) fn build_container_volume_mounts(svc_name: &str, data_mounts: &[String]) -> Vec<ContainerVolumeMount> {
    let prefix = sanitize_vol_prefix(svc_name);
    let mut mounts = Vec::new();
    let mut has_mnt_data = false;
    for (idx, raw) in data_mounts.iter().enumerate() {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "/" {
            continue;
        }
        let cpath = if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        };
        if cpath == "/mnt/data" {
            has_mnt_data = true;
        }
        mounts.push(ContainerVolumeMount {
            host_subdir: format!("vol-{prefix}-{idx}"),
            container_path: cpath,
        });
    }
    if !has_mnt_data {
        mounts.push(ContainerVolumeMount {
            host_subdir: format!("vol-{prefix}-data"),
            container_path: "/mnt/data".to_string(),
        });
    }
    mounts
}

pub(super) fn normalize_container_abs_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.trim().split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Translate a container/service `sqlite_integrity_check` path into its guest `/mnt/data/` relative path
/// using longest-prefix matching with strict `/` path boundaries across BOTH main service & sidecars.
pub(super) fn translate_sqlite_path_for_guest(db_path: &str, svc: &HttpServiceSpec) -> String {
    let norm = normalize_container_abs_path(db_path);
    let mut best: Option<(usize, String)> = None;

    let mut check_mounts = |mounts: Vec<ContainerVolumeMount>| {
        for m in mounts {
            let mp = normalize_container_abs_path(&m.container_path);
            let prefix_with_slash = format!("{mp}/");
            if let Some(rel) = norm.strip_prefix(&prefix_with_slash) {
                if !rel.is_empty() && best.as_ref().is_none_or(|(len, _)| mp.len() > *len) {
                    best = Some((mp.len(), format!("{}/{rel}", m.host_subdir)));
                }
            }
        }
    };

    if svc.erofs_img.is_some() {
        check_mounts(build_container_volume_mounts(&svc.name, &svc.data_mounts));
    }
    for sc in &svc.sidecars {
        if sc.erofs_img.is_some() {
            check_mounts(build_container_volume_mounts(&sc.name, &sc.data_mounts));
        }
    }
    if let Some((_, translated)) = best {
        return translated;
    }
    norm.strip_prefix("/mnt/data/")
        .unwrap_or(&norm)
        .trim_start_matches('/')
        .to_string()
}

pub(crate) struct ResolvedServiceDisks {
    pub(crate) tools_disk: Option<PathBuf>,
    pub(crate) tools_sha256: String,
    pub(crate) container_disks: Vec<PathBuf>,
    pub(crate) sidecar_slots: Vec<Option<String>>,
    pub(crate) app_slot: Option<String>,
}

pub(crate) fn resolve_and_verify_service_disks(
    svc: &HttpServiceSpec,
    resolver: &ArtifactResolver,
    verify_sha: bool,
) -> Result<ResolvedServiceDisks> {
    let (tools_disk, tools_sha256) = if !svc.tools_img.trim().is_empty() {
        let (tp, sha) = resolver.resolve_and_verify(
            "service tools_img",
            &svc.tools_img,
            svc.tools_sha256.as_deref(),
            None,
            verify_sha,
        )?;
        (Some(tp), sha)
    } else {
        (None, String::new())
    };

    let mut container_disks = Vec::new();
    let mut sidecar_slots = Vec::with_capacity(svc.sidecars.len());
    for sc in &svc.sidecars {
        if let Some(erofs_raw) = &sc.erofs_img {
            let (ep, _sha) = resolver.resolve_and_verify(
                &format!("sidecar {:?} container EROFS image", sc.name),
                erofs_raw,
                sc.erofs_sha256.as_deref(),
                Some(&sc.name),
                verify_sha,
            )?;
            let slot = format!("c{}", container_disks.len());
            container_disks.push(ep);
            sidecar_slots.push(Some(slot));
        } else {
            sidecar_slots.push(None);
        }
    }

    let app_slot = if let Some(erofs_raw) = &svc.erofs_img {
        let (ep, _sha) = resolver.resolve_and_verify(
            &format!("service {:?} container EROFS image", svc.name),
            erofs_raw,
            svc.erofs_sha256.as_deref(),
            None,
            verify_sha,
        )?;
        let slot = format!("c{}", container_disks.len());
        container_disks.push(ep);
        Some(slot)
    } else {
        None
    };

    anyhow::ensure!(
        tools_disk.is_some() || app_slot.is_some(),
        "HTTP service {:?} must specify either tools_img (binary/pack) or erofs_img (OCI container)",
        svc.name
    );

    Ok(ResolvedServiceDisks {
        tools_disk,
        tools_sha256,
        container_disks,
        sidecar_slots,
        app_slot,
    })
}

pub(crate) fn build_service_redactor(svc: &HttpServiceSpec) -> Redactor {
    build_service_redactor_with_fuzz(svc, None)
}

pub fn build_service_redactor_full(
    svc: &HttpServiceSpec,
    fuzz: Option<&crate::http_stateful::HttpStatefulFuzzSpec>,
    byo: Option<&ByoWorkloadSpec>,
) -> Redactor {
    let mut r = build_service_redactor_with_fuzz(svc, fuzz);
    if let Some(b) = byo {
        r.ingest_kv_map(&b.env);
        r.ingest_args(&b.workload_cmd);
        r.ingest_args(&b.verify_cmd);
    }
    r
}

pub(crate) fn build_service_redactor_with_fuzz(
    svc: &HttpServiceSpec,
    fuzz: Option<&crate::http_stateful::HttpStatefulFuzzSpec>,
) -> Redactor {
    let mut r = Redactor::new();
    r.ingest_kv_map(&svc.env);
    r.ingest_kv_map(&svc.headers);
    if let Some(f) = fuzz {
        r.ingest_kv_map(&f.headers);
    }
    r.ingest_args(&svc.args);
    if let Some(rc) = &svc.ready_cmd {
        r.ingest_args(rc);
    }
    if let Some(sc) = &svc.setup_cmd {
        r.ingest_args(sc);
    }
    for sidecar in &svc.sidecars {
        r.ingest_kv_map(&sidecar.env);
        r.ingest_args(&sidecar.args);
        if let Some(rc) = &sidecar.ready_cmd {
            r.ingest_args(rc);
        }
    }
    r
}

pub(crate) fn redact_fuzz_for_seed(
    fuzz: &crate::http_stateful::HttpStatefulFuzzSpec,
    redactor: &Redactor,
) -> crate::http_stateful::HttpStatefulFuzzSpec {
    let mut copy = fuzz.clone();
    copy.path_template = redact_query_string_secrets(&redactor.apply_taint(&copy.path_template));
    let mut dummy = BTreeSet::new();
    copy.headers = redact_env_map_with_keys(&copy.headers, &mut dummy);
    for val in copy.headers.values_mut() {
        *val = redactor.scrub_text(val);
    }
    copy
}

pub(super) fn tcg_partial_coverage_note(accel: VmAccel, faults: &HttpFaultsSpec) -> Option<String> {
    if !accel.is_tcg() {
        return None;
    }
    let mut skipped = Vec::new();
    if faults.network_chaos {
        skipped.push("2-VM network_chaos");
    }
    if faults.torn_4k {
        skipped.push("TornWrite4K");
    }
    if faults.branches_per_barrier >= 3 {
        skipped.push("KeepAllUnflushed");
    }
    skipped.push("sampled <=2 barriers");
    Some(format!(
        "TCG partial coverage ({}): run on KVM for full fault matrix",
        skipped.join(", ")
    ))
}

#[cfg(test)]
pub(super) fn redact_env_map(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut keys = BTreeSet::new();
    redact_env_map_with_keys(env, &mut keys)
}

#[cfg(test)]
pub(super) fn cap_outcome_reason(raw: &str) -> String {
    Redactor::default().cap_outcome_reason(raw)
}

pub(crate) fn redact_webhook_for_seed(wh: &HttpWebhookWorkloadSpec, redactor: &Redactor) -> HttpWebhookWorkloadSpec {
    let mut copy = wh.clone();
    copy.mutate = redact_query_string_secrets(&redactor.apply_taint(&copy.mutate));
    if let Some(l) = &copy.list {
        copy.list = Some(redact_query_string_secrets(&redactor.apply_taint(l)));
    }
    if let Some(l) = &copy.lookup {
        copy.lookup = Some(redact_query_string_secrets(&redactor.apply_taint(l)));
    }
    copy.body = redactor.scrub_json_string(&copy.body);
    copy
}

pub(crate) fn redact_ledger_workload_for_seed(
    wl: &HttpLedgerWorkloadSpec,
    redactor: &Redactor,
) -> HttpLedgerWorkloadSpec {
    let mut copy = wl.clone();
    copy.http.seed = redact_query_string_secrets(&redactor.apply_taint(&copy.http.seed));
    copy.http.seed_body = redactor.scrub_json_string(&copy.http.seed_body);
    copy.http.transfer = redact_query_string_secrets(&redactor.apply_taint(&copy.http.transfer));
    copy.http.transfer_body = redactor.scrub_json_string(&copy.http.transfer_body);
    copy.http.balances = redact_query_string_secrets(&redactor.apply_taint(&copy.http.balances));
    if let Some(l) = &copy.http.transfer_lookup {
        copy.http.transfer_lookup = Some(redact_query_string_secrets(&redactor.apply_taint(l)));
    }
    copy
}

pub(crate) fn redact_byo_for_seed(byo: &ByoWorkloadSpec, redactor: &Redactor) -> ByoWorkloadSpec {
    let mut copy = byo.clone();
    copy.workload_cmd = redact_args_vec(&copy.workload_cmd);
    copy.verify_cmd = redact_args_vec(&copy.verify_cmd);
    let mut dummy = BTreeSet::new();
    copy.env = redact_env_map_with_keys(&copy.env, &mut dummy);
    let _ = redactor;
    copy
}

pub(crate) fn redact_service_for_seed(
    svc: &HttpServiceSpec,
    cache_dir: Option<&Path>,
) -> (HttpServiceSpec, Vec<String>) {
    let mut redacted_keys = BTreeSet::new();
    let mut copy = svc.clone();
    if !copy.tools_img.trim().is_empty() {
        copy.tools_img = normalize_artifact_path_for_seed(&copy.tools_img, cache_dir);
    }
    if let Some(ep) = &copy.erofs_img {
        copy.erofs_img = Some(normalize_artifact_path_for_seed(ep, cache_dir));
    }
    copy.env = redact_env_map_with_keys(&copy.env, &mut redacted_keys);
    let mut hdr_redacted = BTreeSet::new();
    copy.headers = redact_env_map_with_keys(&copy.headers, &mut hdr_redacted);
    copy.args = redact_args_vec(&copy.args);
    if let Some(h) = &copy.health {
        copy.health = Some(redact_query_string_secrets(h));
    }
    copy.program = redact_raw_text_secrets(&copy.program);
    if let Some(rc) = &copy.ready_cmd {
        copy.ready_cmd = Some(redact_args_vec(rc));
    }
    if let Some(sc) = &copy.setup_cmd {
        copy.setup_cmd = Some(redact_args_vec(sc));
    }
    for sc in &mut copy.sidecars {
        if let Some(ep) = &sc.erofs_img {
            sc.erofs_img = Some(normalize_artifact_path_for_seed(ep, cache_dir));
        }
        sc.env = redact_env_map_with_keys(&sc.env, &mut redacted_keys);
        sc.args = redact_args_vec(&sc.args);
        sc.program = redact_raw_text_secrets(&sc.program);
        if let Some(rc) = &sc.ready_cmd {
            sc.ready_cmd = Some(redact_args_vec(rc));
        }
    }
    (copy, redacted_keys.into_iter().collect())
}

pub(crate) fn sanitize_transfer_attempt_for_seed(att: &TransferAttempt, redactor: &Redactor) -> TransferAttempt {
    let mut c = att.clone();
    match &mut c.outcome {
        TransferOutcome::Rejected { reason } | TransferOutcome::Indeterminate { reason } => {
            *reason = redactor.cap_outcome_reason(reason);
        }
        TransferOutcome::Committed { tx_id } => {
            if let Some(id) = tx_id {
                *id = redactor.cap_outcome_reason(id);
            }
        }
    }
    c
}

pub(crate) fn sanitize_webhook_attempt_for_seed(att: &WebhookAttempt, redactor: &Redactor) -> WebhookAttempt {
    let mut c = att.clone();
    match &mut c.outcome {
        WebhookOutcome::Rejected { reason } | WebhookOutcome::Indeterminate { reason } => {
            *reason = redactor.cap_outcome_reason(reason);
        }
        WebhookOutcome::Committed => {}
    }
    c
}

pub(crate) fn sanitize_history_op_for_seed(
    op: &crate::linearizability::HistoryOp,
    redactor: &Redactor,
) -> crate::linearizability::HistoryOp {
    let mut c = op.clone();
    match &mut c.outcome {
        crate::linearizability::OpOutcome::Err { reason }
        | crate::linearizability::OpOutcome::Indeterminate { reason } => {
            *reason = redactor.cap_outcome_reason(reason);
        }
        crate::linearizability::OpOutcome::Ok {
            output: crate::linearizability::KvOutput::ReadVal { value: Some(v) },
        } => {
            if !crate::http_stateful::verify_value_integrity(v) {
                let scrubbed = redactor.scrub_untrusted_output(v);
                *v = if scrubbed.starts_with("CORRUPT:") {
                    scrubbed
                } else {
                    format!("CORRUPT:{scrubbed}")
                };
            }
        }
        crate::linearizability::OpOutcome::Ok { .. } => {}
    }
    c
}

pub(crate) fn has_redacted_request_fields(
    svc: &HttpServiceSpec,
    wl: &HttpLedgerWorkloadSpec,
    wh: Option<&HttpWebhookWorkloadSpec>,
    byo: Option<&ByoWorkloadSpec>,
    fuzz: Option<&crate::http_stateful::HttpStatefulFuzzSpec>,
) -> bool {
    if svc.headers.values().any(|v| v.contains("<REDACTED>"))
        || svc.program.contains("<REDACTED>")
        || svc.args.iter().any(|a| a.contains("<REDACTED>"))
        || svc
            .setup_cmd
            .as_ref()
            .is_some_and(|c| c.iter().any(|a| a.contains("<REDACTED>")))
        || svc
            .ready_cmd
            .as_ref()
            .is_some_and(|c| c.iter().any(|a| a.contains("<REDACTED>")))
        || svc.sidecars.iter().any(|sc| {
            sc.program.contains("<REDACTED>")
                || sc.args.iter().any(|a| a.contains("<REDACTED>"))
                || sc
                    .ready_cmd
                    .as_ref()
                    .is_some_and(|c| c.iter().any(|a| a.contains("<REDACTED>")))
        })
    {
        return true;
    }
    if let Some(f) = fuzz {
        if f.path_template.contains("<REDACTED>")
            || f.headers.values().any(|v| v.contains("<REDACTED>"))
        {
            return true;
        }
    }
    if let Some(b) = byo {
        return b.workload_cmd.iter().any(|a| a.contains("<REDACTED>"))
            || b.verify_cmd.iter().any(|a| a.contains("<REDACTED>"))
            || b.env.values().any(|v| v.contains("<REDACTED>"));
    }
    if let Some(w) = wh {
        w.mutate.contains("<REDACTED>")
            || w.body.contains("<REDACTED>")
            || w.list.as_deref().is_some_and(|s| s.contains("<REDACTED>"))
            || w.lookup.as_deref().is_some_and(|s| s.contains("<REDACTED>"))
    } else {
        wl.http.seed.contains("<REDACTED>")
            || wl.http.seed_body.contains("<REDACTED>")
            || wl.http.transfer.contains("<REDACTED>")
            || wl.http.transfer_body.contains("<REDACTED>")
            || wl.http.balances.contains("<REDACTED>")
            || wl
                .http
                .transfer_lookup
                .as_deref()
                .is_some_and(|s| s.contains("<REDACTED>"))
    }
}

pub(super) fn build_pod_hosts(svc: &HttpServiceSpec) -> Vec<String> {
    let mut hosts = vec![svc.name.clone()];
    for sc in &svc.sidecars {
        if !sc.name.is_empty() && !hosts.contains(&sc.name) {
            hosts.push(sc.name.clone());
        }
    }
    for mk in &svc.mocks {
        for h in &mk.hosts {
            let trimmed = h.trim();
            if !trimmed.is_empty() && !hosts.iter().any(|x| x == trimmed) {
                hosts.push(trimmed.to_string());
            }
        }
    }
    hosts
}

pub(crate) async fn start_service_stack_with_mocks(
    vm: &mut RunningVm,
    svc: &HttpServiceSpec,
    disks: &ResolvedServiceDisks,
    accel: VmAccel,
    probe_net_ip: bool,
    run_setup: bool,
    seed_effects: &[MockEffectRecord],
) -> Result<BTreeMap<String, String>> {
    let endpoints = start_service_mocks(vm, &svc.mocks, seed_effects).await?;
    let effective_svc = inject_mock_env_into_service(svc, &endpoints);
    start_service_stack(vm, &effective_svc, disks, accel, probe_net_ip, run_setup).await?;
    Ok(endpoints)
}

pub(super) async fn start_service_stack(
    vm: &mut RunningVm,
    svc: &HttpServiceSpec,
    disks: &ResolvedServiceDisks,
    accel: VmAccel,
    probe_net_ip: bool,
    run_setup: bool,
) -> Result<()> {
    let pod_hosts = build_pod_hosts(svc);
    let upper_mb = (svc.memory_mb / 4).clamp(32, 128);
    let default_sidecar_ms = if accel.is_tcg() { 60_000 } else { 20_000 };
    let default_app_ms = if accel.is_tcg() { 45_000 } else { 15_000 };

    for (idx, sc) in svc.sidecars.iter().enumerate() {
        let ready_ms = sc.ready_timeout_ms.unwrap_or(default_sidecar_ms);
        if let Some(slot) = &disks.sidecar_slots[idx] {
            let mut argv = Vec::new();
            if !sc.program.is_empty() {
                argv.push(sc.program.clone());
            }
            argv.extend(sc.args.iter().cloned());
            let spec = ContainerSpec {
                name: sc.name.clone(),
                disk_slot: slot.clone(),
                argv,
                env: sc.env.clone(),
                working_dir: sc.working_dir.clone(),
                user: sc.user.clone(),
                volume_mounts: build_container_volume_mounts(&sc.name, &sc.data_mounts),
                pod_hosts: pod_hosts.clone(),
                upper_tmpfs_mb: upper_mb,
                ready_tcp: sc.ready_tcp.clone(),
                ready_http_path: None,
                ready_cmd: sc.ready_cmd.clone(),
                ready_timeout_ms: ready_ms,
                idle_init: false,
                monotonic_offset_ms: None,
            };
            vm.container_start(spec)
                .await
                .with_context(|| format!("failed to start container sidecar {}", sc.name))?;
        } else {
            vm.service_start(
                &sc.program,
                sc.args.clone(),
                sc.env.clone(),
                sc.ready_tcp.clone(),
                None,
                ready_ms,
            )
            .await
            .with_context(|| format!("failed to start sidecar {}", sc.name))?;
        }
    }

    let probe_host = if probe_net_ip { "10.77.0.1" } else { "127.0.0.1" };
    let app_ready_ms = svc.ready_timeout_ms.unwrap_or(default_app_ms);

    if svc.oneshot {
        if disks.app_slot.is_none() && svc.monotonic_offset_ms.is_some_and(|m| m != 0) {
            bail!(
                "monotonic_offset_ms is not supported for non-container oneshot service {:?} (use an OCI container image or a daemon service)",
                svc.name
            );
        }
        // Oneshot CLI / embedded DB target:
        // - For OCI containers, start PID-1 `idle_init` so overlayfs + `/mnt/data` bind mounts
        //   remain live for `RunCommand` (`setns`) even on distroless/scratch images!
        // - For binary/pack targets, skip background daemon launch (invoked directly via `RunCommand`).
        if let Some(slot) = &disks.app_slot {
            let spec = ContainerSpec {
                name: svc.name.clone(),
                disk_slot: slot.clone(),
                argv: Vec::new(),
                env: svc.env.clone(),
                working_dir: svc.working_dir.clone(),
                user: svc.user.clone(),
                volume_mounts: build_container_volume_mounts(&svc.name, &svc.data_mounts),
                pod_hosts,
                upper_tmpfs_mb: upper_mb,
                ready_tcp: None,
                ready_http_path: None,
                ready_cmd: None,
                ready_timeout_ms: app_ready_ms,
                idle_init: true,
                monotonic_offset_ms: svc.monotonic_offset_ms,
            };
            vm.container_start(spec)
                .await
                .with_context(|| format!("failed starting oneshot OCI container {}", svc.name))?;
        }
    } else {
        let ready_addr = svc.port.map(|p| format!("{probe_host}:{p}"));
        let ready_http_path = if ready_addr.is_some() {
            match svc.health.as_deref() {
                Some(h) if !h.trim().is_empty() => Some(parse_method_path(h)?.1),
                _ => None,
            }
        } else {
            None
        };

        let res = if let Some(slot) = &disks.app_slot {
            let mut argv = Vec::new();
            if !svc.program.is_empty() {
                argv.push(svc.program.clone());
            }
            argv.extend(svc.args.iter().cloned());
            let spec = ContainerSpec {
                name: svc.name.clone(),
                disk_slot: slot.clone(),
                argv,
                env: svc.env.clone(),
                working_dir: svc.working_dir.clone(),
                user: svc.user.clone(),
                volume_mounts: build_container_volume_mounts(&svc.name, &svc.data_mounts),
                pod_hosts,
                upper_tmpfs_mb: upper_mb,
                ready_tcp: ready_addr.clone(),
                ready_http_path,
                ready_cmd: svc.ready_cmd.clone(),
                ready_timeout_ms: app_ready_ms,
                idle_init: false,
                monotonic_offset_ms: svc.monotonic_offset_ms,
            };
            vm.container_start(spec).await
        } else {
            vm.service_start_with_options(
                Some(svc.name.clone()),
                &svc.program,
                svc.args.clone(),
                svc.env.clone(),
                ready_addr.clone(),
                ready_http_path,
                app_ready_ms,
                svc.monotonic_offset_ms,
            )
            .await
        };
        res.with_context(|| match svc.port {
            Some(p) => format!(
                "failed to start service {} (ready_addr={ready_addr:?}; ensure your app binds 0.0.0.0:{p})",
                svc.name
            ),
            None => format!(
                "failed to start service {} (ready_addr={ready_addr:?}; check ready_cmd and daemon logs)",
                svc.name
            ),
        })?;
    }

    if run_setup {
        if let Some(cmd) = svc.setup_cmd.as_ref().filter(|c| !c.is_empty()) {
            let setup_timeout = if accel.is_tcg() { 60_000 } else { 20_000 };
            let setup_target = if disks.app_slot.is_some() {
                CommandExecTarget::Container {
                    name: svc.name.clone(),
                }
            } else {
                CommandExecTarget::Guest
            };
            let mut setup_env = svc.env.clone();
            if svc.oneshot {
                setup_env.insert("NEMESIS_DATA".to_string(), "/mnt/data".to_string());
            }
            if disks.tools_disk.is_some() {
                setup_env.insert(
                    "NEMESIS_SCRIPTS".to_string(),
                    "/mnt/tools/scripts".to_string(),
                );
            }
            let out = vm
                .run_command_streaming(
                    setup_target,
                    cmd.clone(),
                    setup_env,
                    None,
                    None,
                    false,
                    false,
                    false,
                    false,
                    Vec::new(),
                    setup_timeout,
                    |_, _| {},
                )
                .await
                .with_context(|| format!("failed to run service.setup_cmd in {}", svc.name))?;
            if out.timed_out {
                bail!(
                    "service.setup_cmd timed out after {setup_timeout}ms in {}",
                    svc.name
                );
            }
            if out.exit_code != 0 {
                let redactor = build_service_redactor(svc);
                let out_s = redactor.cap_outcome_reason(&out.stdout);
                let err_s = redactor.cap_outcome_reason(&out.stderr);
                bail!(
                    "service.setup_cmd exited with code {} in {} (stdout={out_s:?}, stderr={err_s:?})",
                    out.exit_code,
                    svc.name
                );
            }
        }
    }
    Ok(())
}

pub(crate) async fn send_http_via_vm(
    vm: &mut RunningVm,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    concurrent: usize,
    timeout_ms: u64,
) -> Result<(ClientOpOutcome, Option<GuestHttpResp>)> {
    let op_json = serde_json::json!({
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "concurrent": concurrent,
    })
    .to_string();
    let out = vm.client_op(0, "@http", &op_json, timeout_ms).await?;
    let parsed = serde_json::from_str::<GuestHttpResp>(&out.result_json).ok();
    Ok((out, parsed))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_http_via_mux(
    vm: &nemesis_vm::MultiplexedVm,
    worker_id: u8,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
    concurrent: usize,
    timeout_ms: u64,
) -> Result<(ClientOpOutcome, Option<GuestHttpResp>)> {
    let op_json = serde_json::json!({
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "concurrent": concurrent,
    })
    .to_string();
    let out = vm.client_op(worker_id, "@http", &op_json, timeout_ms).await?;
    let parsed = serde_json::from_str::<GuestHttpResp>(&out.result_json).ok();
    Ok((out, parsed))
}

fn lookup_body_indicates_rejection(body: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    let status = val
        .get("status")
        .or_else(|| val.get("state"))
        .and_then(|v| v.as_str());
    matches!(
        status.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("rejected" | "failed" | "aborted" | "declined" | "error")
    )
}

fn parse_balances_response(
    out: &ClientOpOutcome,
    parsed: Option<GuestHttpResp>,
) -> std::result::Result<BTreeMap<String, i64>, String> {
    let resp = parsed.ok_or_else(|| {
        format!(
            "GET balances failed (ok={} timed_out={} err={:?}): {:?}",
            out.ok, out.timed_out, out.error, out.result_json
        )
    })?;
    if !matches!(resp.status, Some(200..=299)) {
        return Err(format!(
            "GET balances returned non-2xx {:?}: {}",
            resp.status, resp.body
        ));
    }
    parse_balances_json(&resp.body).map_err(|e| format!("{e:#}"))
}

fn apply_transfer_lookup_response(
    lk_url: &str,
    key: &str,
    lk_out: &ClientOpOutcome,
    lk_parsed: Option<GuestHttpResp>,
    map: &mut BTreeMap<String, u64>,
) -> std::result::Result<(), String> {
    let lr = lk_parsed.ok_or_else(|| {
        format!(
            "transfer_lookup {lk_url} failed (ok={} timed_out={} err={:?})",
            lk_out.ok, lk_out.timed_out, lk_out.error
        )
    })?;
    match lr.status {
        Some(200..=299) => {
            // Pure standard HTTP presence (`count = 1`), skipping explicitly persisted
            // rejected/failed records so compliant servers that log rejected attempts do not
            // false-positive as `RejectedTransferApplied`.
            if !lookup_body_indicates_rejection(&lr.body) {
                map.insert(key.to_string(), 1);
            }
            Ok(())
        }
        Some(404) => Ok(()),
        other => Err(format!(
            "transfer_lookup {lk_url} returned unexpected status {other:?}: {}",
            lr.body.trim()
        )),
    }
}

/// Query balances (+ optional `transfer_lookup`) over a [`MultiplexedVm`].
/// Outer `Err` indicates a host/VM virtio-serial transport failure (harness error, exit 1);
/// inner `Err(String)` indicates an HTTP/JSON application failure (oracle violation, exit 2).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn query_ledger_snapshot_via_mux(
    caller_vm: &nemesis_vm::MultiplexedVm,
    base_url: &str,
    endpoints: &HttpEndpointsSpec,
    base_headers: &BTreeMap<String, String>,
    keys_to_lookup: &[String],
    snapshot_id: u64,
    phase: &str,
    clock_origin: Instant,
) -> Result<std::result::Result<BalanceSnapshot, String>> {
    let (bal_method, bal_path) = parse_method_path(&endpoints.balances)?;
    let url = format!("{base_url}{bal_path}");
    let (out, parsed) =
        send_http_via_mux(caller_vm, 0, &bal_method, &url, base_headers, "", 1, 4_000).await?;
    let balances = match parse_balances_response(&out, parsed) {
        Ok(b) => b,
        Err(msg) => return Ok(Err(msg)),
    };

    let committed_keys = if let Some(lookup_tpl) = &endpoints.transfer_lookup {
        let (lk_method, lk_path_tpl) = parse_method_path(lookup_tpl)?;
        let mut map = BTreeMap::new();
        for key in keys_to_lookup {
            let path = render_template(&lk_path_tpl, &[("idempotency_key", key.clone())]);
            let lk_url = format!("{base_url}{path}");
            let (lk_out, lk_parsed) = send_http_via_mux(
                caller_vm,
                0,
                &lk_method,
                &lk_url,
                base_headers,
                "",
                1,
                3_000,
            )
            .await?;
            if let Err(msg) =
                apply_transfer_lookup_response(&lk_url, key, &lk_out, lk_parsed, &mut map)
            {
                return Ok(Err(msg));
            }
        }
        Some(map)
    } else {
        None
    };

    Ok(Ok(BalanceSnapshot {
        snapshot_id,
        taken_at_ns: clock_origin.elapsed().as_nanos() as u64,
        node_id: 1,
        phase: phase.to_string(),
        balances,
        committed_keys,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn query_ledger_snapshot(
    caller_vm: &mut RunningVm,
    base_url: &str,
    endpoints: &HttpEndpointsSpec,
    base_headers: &BTreeMap<String, String>,
    keys_to_lookup: &[String],
    snapshot_id: u64,
    phase: &str,
    clock_origin: Instant,
) -> Result<BalanceSnapshot> {
    let (bal_method, bal_path) = parse_method_path(&endpoints.balances)?;
    let url = format!("{base_url}{bal_path}");
    let (out, parsed) =
        send_http_via_vm(caller_vm, &bal_method, &url, base_headers, "", 1, 4_000).await?;
    let balances = parse_balances_response(&out, parsed).map_err(anyhow::Error::msg)?;

    let committed_keys = if let Some(lookup_tpl) = &endpoints.transfer_lookup {
        let (lk_method, lk_path_tpl) = parse_method_path(lookup_tpl)?;
        let mut map = BTreeMap::new();
        for key in keys_to_lookup {
            let path = render_template(&lk_path_tpl, &[("idempotency_key", key.clone())]);
            let lk_url = format!("{base_url}{path}");
            let (lk_out, lk_parsed) = send_http_via_vm(
                caller_vm,
                &lk_method,
                &lk_url,
                base_headers,
                "",
                1,
                3_000,
            )
            .await?;
            apply_transfer_lookup_response(&lk_url, key, &lk_out, lk_parsed, &mut map)
                .map_err(anyhow::Error::msg)?;
        }
        Some(map)
    } else {
        None
    };

    Ok(BalanceSnapshot {
        snapshot_id,
        taken_at_ns: clock_origin.elapsed().as_nanos() as u64,
        node_id: 1,
        phase: phase.to_string(),
        balances,
        committed_keys,
    })
}

pub(super) fn compute_http_digest(kinds: &[ViolationKind], phase: &str, msg: &str) -> String {
    let mut h = Sha256::new();
    for k in kinds {
        h.update(format!("{k:?}|").as_bytes());
    }
    h.update(format!("phase={phase}|").as_bytes());
    h.update(msg.as_bytes());
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) struct PlannedTransfer {
    pub(crate) key: String,
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) amount: i64,
}

pub(crate) fn plan_transfers(spec: &HttpLedgerWorkloadSpec) -> Result<Vec<PlannedTransfer>> {
    anyhow::ensure!(
        spec.accounts.len() >= 2,
        "HTTP ledger workload requires at least 2 accounts"
    );
    let n_acct = spec.accounts.len();
    let mut out = Vec::with_capacity(spec.ops);
    for i in 0..spec.ops {
        let from_idx = i % n_acct;
        let to_idx = (i + 1 + ((i / n_acct) % (n_acct - 1))) % n_acct;
        // Distinct deterministic amounts per logical transfer so double-charges and lost
        // transfers can never cancel each other out under black-box balance reconciliation.
        let amount = 100 + ((i as i64) * 37);
        out.push(PlannedTransfer {
            key: format!("tx-{:04}", i + 1),
            from: spec.accounts[from_idx].clone(),
            to: spec.accounts[to_idx].clone(),
            amount,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub(super) struct HttpReplayTarget {
    pub(super) barrier_flush: Option<u64>,
    pub(super) barrier_anchor: Option<BarrierAnchor>,
    pub(super) expect_barrier_phase: bool,
    pub(super) require_torn_4k: bool,
    pub(super) require_keep_all: bool,
    pub(super) verify_fix_mode: bool,
    pub(super) max_window_barriers: usize,
    pub(super) min_committed_ops: Option<u64>,
    pub(super) artifact_changed: Option<bool>,
    pub(super) seed_sha256: Option<String>,
    pub(super) config_sha256: Option<String>,
    pub(super) partial_coverage_note_extra: Option<String>,
    pub(super) live_verify_attempts: usize,
    pub(super) min_live_verify_attempts: usize,
}

/// Exact live firing evidence collected during an HTTP gate run for sealed `TrialVerdict`
/// enforcement (v0.5 non-`fsync` chaos + Antithesis-style `PropertyLedger`).
#[derive(Debug, Clone, Default)]
pub(crate) struct HttpV05Evidence {
    pub(crate) clock_steps_applied: u64,
    pub(crate) cpu_freezes_verified: u64,
    pub(crate) cpu_throttles_applied: u64,
    pub(crate) memory_high_events: u64,
    pub(crate) memory_oom_kills: u64,
    pub(crate) nbd_delays_injected: u64,
    pub(crate) net_gray_frames_affected: u64,
    pub(crate) tcp_mss_clamped: u64,
    pub(crate) tcp_rsts_injected: u64,
    pub(crate) properties: crate::properties::PropertyLedger,
}

impl HttpV05Evidence {
    pub(crate) fn new(props_cfg: &crate::properties::PropertyConfig) -> Self {
        Self {
            properties: crate::properties::PropertyLedger::from_config(props_cfg),
            ..Default::default()
        }
    }

    pub(super) fn apply_to_coverage(
        &self,
        faults: &HttpFaultsSpec,
        strict_properties: bool,
        replay_target: Option<&HttpReplayTarget>,
        cov: &mut CoverageProof,
        reqs: &mut CoverageRequirements,
    ) {
        cov.clock_steps_applied = cov.clock_steps_applied.saturating_add(self.clock_steps_applied);
        cov.cpu_freezes_verified = cov.cpu_freezes_verified.saturating_add(self.cpu_freezes_verified);
        cov.cpu_throttles_applied = cov.cpu_throttles_applied.saturating_add(self.cpu_throttles_applied);
        cov.memory_high_events = cov.memory_high_events.saturating_add(self.memory_high_events);
        cov.memory_oom_kills = cov.memory_oom_kills.saturating_add(self.memory_oom_kills);
        cov.nbd_delays_injected = cov.nbd_delays_injected.saturating_add(self.nbd_delays_injected);
        cov.net_gray_frames_affected = cov
            .net_gray_frames_affected
            .saturating_add(self.net_gray_frames_affected);
        cov.tcp_mss_clamped = cov.tcp_mss_clamped.saturating_add(self.tcp_mss_clamped);
        cov.tcp_rsts_injected = cov.tcp_rsts_injected.saturating_add(self.tcp_rsts_injected);

        if faults.clock_step_ms.is_some() {
            reqs.require_clock_chaos_fired = true;
        }
        if faults.cpu_freeze_ms.is_some_and(|m| m > 0)
            || faults.vm_pause_ms.is_some_and(|m| m > 0)
            || faults.cpu_throttle_pct.is_some()
        {
            reqs.require_cpu_chaos_fired = true;
        }
        if faults.memory_pressure_pct.is_some() {
            reqs.require_memory_pressure_fired = true;
        }
        if faults.oom_kill {
            reqs.require_memory_oom_fired = true;
        }
        if faults.slow_disk_ms.is_some_and(|m| m > 0)
            || faults.nbd_fault_schedule.as_ref().is_some_and(schedule_has_delay_faults)
        {
            reqs.require_slow_disk_fired = true;
        }

        let prop_eval = self.properties.evaluate(true, strict_properties);
        self.properties
            .apply_to_coverage(&prop_eval, true, cov, reqs);

        if let Some(rt) = replay_target {
            if rt.min_live_verify_attempts > 0 {
                cov.live_verify_attempts = rt.live_verify_attempts as u32;
                reqs.min_live_verify_attempts = rt.min_live_verify_attempts as u32;
            }
        }
    }

    pub(super) fn persist_properties_if_any(&self, out_dir: Option<&Path>) {
        if let Some(dir) = out_dir {
            if !self.properties.records.is_empty() || self.properties.dropped_events > 0 {
                if let Ok(json) = serde_json::to_string_pretty(&self.properties) {
                    let _ = std::fs::write(dir.join("properties.json"), json);
                }
            }
        }
    }
}

pub(super) fn schedule_has_error_faults(sched: &NbdFaultSchedule) -> bool {
    sched.fail_write_at.is_some()
        || sched.fail_flush_at.is_some()
        || sched.fail_read_at.is_some()
        || sched
            .rules
            .iter()
            .any(|r| matches!(r.action, nemesis_nbd::NbdFaultAction::Error))
}

pub(super) fn schedule_has_delay_faults(sched: &NbdFaultSchedule) -> bool {
    sched
        .rules
        .iter()
        .any(|r| !matches!(r.action, nemesis_nbd::NbdFaultAction::Error))
}

/// Drain both file-buffered (`DrainProperties`) and streamed (`nemesis.props`) assertions from a VM
/// before teardown or crash. Synchronizes `DrainProperties` FIRST and gives the host `props_task`
/// a brief window to flush any in-flight `nemesis.props` lines before `kill_hard()` aborts it!
pub(crate) async fn drain_vm_properties(
    vm: &mut RunningVm,
    ledger: &mut crate::properties::PropertyLedger,
    redactor: &Redactor,
) {
    if !vm.is_vcpu_paused() {
        if let Ok((lines, dropped, truncated)) = vm.drain_properties(false).await {
            ledger.ingest_lines(&lines, redactor);
            ledger.record_dropped(dropped, truncated);
        }
        if vm.ready_info().props_port_ready {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    let streamed = vm.take_streamed_properties();
    ledger.ingest_lines(&streamed.lines, redactor);
    ledger.record_dropped(streamed.dropped, false);
}

pub(super) fn build_http_fault_schedule(
    faults: &HttpFaultsSpec,
    prefix: &str,
    total_ops: usize,
) -> Result<(Option<NbdFaultSchedule>, Option<usize>)> {
    if let Some(sched) = &faults.nbd_fault_schedule {
        sched.validate()?;
        return Ok((Some(sched.clone()), faults.eio_at_op));
    }
    let mut rules = Vec::new();
    let mut target_idx_out = None;
    if faults.disk_eio && total_ops > 0 {
        let target_idx = faults
            .eio_at_op
            .unwrap_or(total_ops / 2)
            .min(total_ops.saturating_sub(1));
        let marker = format!("{prefix}:{target_idx}");
        let disarm = format!("after_{prefix}:{target_idx}");
        rules.push(NbdFaultRule {
            matcher: NbdFaultMatcher::WriteShape {
                after_marker: Some(marker),
                before_marker: Some(disarm),
                min_len: Some(4096),
                max_len: None,
                inplace: None,
                fua: None,
                nth: 1,
            },
            action: Default::default(),
            error: NbdErrKind::Eio,
            count: 1,
            sticky: false,
            label: Some(format!("http_disk_eio:{prefix}:{target_idx}")),
        });
        target_idx_out = Some(target_idx);
    }
    if let Some(ms) = faults.slow_disk_ms.filter(|&m| m > 0) {
        if total_ops > 0 {
            let target_idx = (total_ops / 2).min(total_ops.saturating_sub(1));
            let marker = format!("{prefix}:{target_idx}");
            let disarm = format!("after_{prefix}:{target_idx}");
            rules.push(NbdFaultRule {
                matcher: NbdFaultMatcher::WriteShape {
                    after_marker: Some(marker),
                    before_marker: Some(disarm),
                    min_len: Some(512),
                    max_len: None,
                    inplace: None,
                    fua: None,
                    nth: 1,
                },
                action: nemesis_nbd::NbdFaultAction::Delay {
                    min_ms: (ms / 2).max(1),
                    max_ms: ms,
                },
                error: NbdErrKind::Eio,
                count: 8,
                sticky: false,
                label: Some(format!("http_slow_disk:{prefix}:{target_idx}:{ms}ms")),
            });
            if target_idx_out.is_none() {
                target_idx_out = Some(target_idx);
            }
        }
    }
    if !rules.is_empty() {
        let sched = NbdFaultSchedule {
            fail_write_at: None,
            fail_flush_at: None,
            fail_read_at: None,
            error: NbdErrKind::Eio,
            sticky: false,
            rules,
        };
        return Ok((Some(sched), target_idx_out));
    }
    Ok((None, None))
}

/// Apply armed v0.5 live non-storage chaos (`clock_step_ms`, `cpu_throttle_pct`, `cpu_freeze_ms`,
/// `memory_pressure_pct`, `oom_kill`) inside a running service microVM and record exact proof counters.
///
/// Crucially, `cpu_freeze_ms` arms `cgroup.freeze=1` with `auto_thaw_ms = freeze_ms` and returns
/// IMMEDIATELY without sleeping, so the caller's live HTTP request / workload immediately overlaps
/// the frozen target cgroup instead of executing after thaw!
pub(super) async fn inject_http_v05_live_chaos(
    srv_vm: &mut RunningVm,
    faults: &HttpFaultsSpec,
    allow_cgroup_ops: bool,
    ev: &mut HttpV05Evidence,
) -> Result<()> {
    if let Some(delta_ms) = faults.clock_step_ms {
        let _ = srv_vm.clock_step(delta_ms).await?;
        ev.clock_steps_applied = ev.clock_steps_applied.saturating_add(1);
    }
    if let Some(pause_ms) = faults.vm_pause_ms.filter(|&m| m > 0) {
        let dur = pause_ms.min(3_000);
        srv_vm.qmp_stop().await?;
        tokio::time::sleep(std::time::Duration::from_millis(dur)).await;
        srv_vm.qmp_cont().await?;
        ev.cpu_freezes_verified = ev.cpu_freezes_verified.saturating_add(1);
    }
    if allow_cgroup_ops {
        if let Some(pct) = faults.cpu_throttle_pct {
            let _ = srv_vm.cpu_throttle(None, Some(pct), 100_000).await?;
            ev.cpu_throttles_applied = ev.cpu_throttles_applied.saturating_add(1);
        }
        if faults.memory_pressure_pct.is_some() || faults.oom_kill {
            let headroom_bytes = faults
                .oom_kill
                .then(|| faults.oom_headroom_mb.unwrap_or(4).saturating_mul(1024 * 1024));
            let ms = srv_vm
                .memory_limit(
                    None,
                    None,
                    None,
                    faults.memory_pressure_pct,
                    headroom_bytes,
                    faults.oom_group,
                    false,
                )
                .await?;
            ev.memory_high_events = ev.memory_high_events.max(ms.high_events);
            ev.memory_oom_kills = ev.memory_oom_kills.max(ms.oom_kill_events);
        }
        if let Some(jitter_ms) = faults.thread_jitter_ms.filter(|&m| m > 0) {
            let dur = jitter_ms.min(3_000);
            let _ = srv_vm.process_jitter(None, dur, faults.base_seed).await?;
        }
        if let Some(freeze_ms) = faults.cpu_freeze_ms.filter(|&m| m > 0) {
            let dur = freeze_ms.min(15_000);
            // Non-blocking freeze with guest auto-thaw watchdog = `dur` so the immediately following
            // HTTP request / BYO workload genuinely hits the frozen target process!
            let frz = srv_vm.process_freeze(None, true, dur).await?;
            if frz.frozen_verified {
                ev.cpu_freezes_verified = ev.cpu_freezes_verified.saturating_add(1);
            }
        }
    }
    Ok(())
}

/// Sample final cgroup memory pressure / OOM-kill counters BEFORE clearing all active v0.5
/// cgroup throttles/freezes/memory limits. When the Linux kernel genuinely OOM-killed the target
/// service (`ev.memory_oom_kills > 0` on a non-oneshot service), automatically restart the service
/// stack on the existing persistent `/mnt/data` volume (`run_setup = false`, modeling Kubernetes /
/// systemd restart) so crash-safe services get 0 false positives while broken post-OOM recovery is
/// caught cleanly!
#[allow(clippy::too_many_arguments)]
pub(crate) async fn clear_http_v05_live_chaos(
    srv_vm: &mut RunningVm,
    svc: &HttpServiceSpec,
    disks: &ResolvedServiceDisks,
    accel: VmAccel,
    use_two_vm_net: bool,
    faults: &HttpFaultsSpec,
    mock_endpoints: &BTreeMap<String, String>,
    ev: &mut HttpV05Evidence,
) -> Result<bool> {
    let allow_cgroup_ops = !svc.oneshot;
    if allow_cgroup_ops && faults.has_live_non_storage_chaos() {
        if faults.memory_pressure_pct.is_some() || faults.oom_kill {
            if let Ok(ms) = srv_vm.memory_stats(None).await {
                ev.memory_high_events = ev.memory_high_events.max(ms.high_events);
                ev.memory_oom_kills = ev.memory_oom_kills.max(ms.oom_kill_events);
            }
        }
        let _ = srv_vm.process_freeze(None, false, 3_000).await;
        let _ = srv_vm.cpu_throttle(None, None, 100_000).await;
        let _ = srv_vm
            .memory_limit(None, None, None, None, None, false, true)
            .await;

        if ev.memory_oom_kills > 0 {
            let _ = srv_vm.service_stop().await;
            // Restart ONLY the service/sidecar stack while preserving live guest-agent MockManager
            // servers & pre-OOM mock effect logs (which live in `/sys/fs/cgroup/agent`)!
            let effective_svc = inject_mock_env_into_service(svc, mock_endpoints);
            start_service_stack(srv_vm, &effective_svc, disks, accel, use_two_vm_net, false)
                .await
                .context("service failed to recover/restart after cgroup v2 OOMKill")?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn stamp_http_marker(
    srv_vm: &mut RunningVm,
    srv_nbd: &NbdServerHandle,
    marker_id: &str,
    op_index: Option<u64>,
    fence: MarkerFence,
) {
    let quiesced = if fence != MarkerFence::None {
        matches!(srv_vm.op_marker(marker_id, fence).await, Ok((_, true)))
    } else {
        true
    };
    srv_nbd.set_op_marker(Some(marker_id.to_string()), op_index, quiesced);
}

/// Shared 0-RAM-snapshot Mid-Recovery Double-Crash (Stage 2) for HTTP/BYO/Fuzz/Webhook services.
///
/// Boots Recovery VM #1 on `crash1_snap` with NBD barrier recording enabled so filesystem journal
/// replay and application WAL recovery execute, then cuts Crash #2 at a captured recovery
/// `PreFlushBarrier` (or trailing recovery writes). If Crash #1 already broke mount/fs_health or
/// service startup, returns `crash1_snap` unmodified so the final recovery oracle reports Crash #1
/// cleanly; harness/QEMU boot failures propagate as `Err`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_http_recovery_crash_stage2(
    assets: &GuestAssets,
    svc: &HttpServiceSpec,
    rd: &ResolvedServiceDisks,
    accel: VmAccel,
    fs_type: FsType,
    rec1_dir: &Path,
    crash1_snap: DurableSnapshot,
    seed: u64,
    torn_recovery: bool,
) -> Result<DurableSnapshot> {
    std::fs::create_dir_all(rec1_dir)?;
    let sock = rec1_dir.join("nbd.sock");
    let rec1_nbd = NbdServerHandle::start(
        sock.clone(),
        BlockStore::from_durable_snapshot(crash1_snap.clone().normalize_for_reboot())
            .with_barrier_recording(true),
        NbdServerOptions::default(),
    )
    .await?;
    let mut rcfg = VmConfig::new(assets.clone(), sock, rec1_dir, accel);
    rcfg.fs_type = fs_type.as_str().to_string();
    rcfg.memory_mb = svc.memory_mb;
    rcfg.vcpus = svc.vcpus.clamp(1, 4);
    rcfg.tools_disk = rd.tools_disk.clone();
    rcfg.container_disks = rd.container_disks.clone();
    rcfg.require_mount_ok = false;

    let mut rec1_vm = match RunningVm::boot(rcfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = rec1_nbd.shutdown().await;
            return Err(e).context("recovery_crash stage-1 VM harness failed to boot");
        }
    };
    let ready = rec1_vm.ready_info().clone();
    if !ready.mount_ok || ready.fs_health.degraded_reason(0).is_some() {
        let _ = rec1_vm.kill_hard().await;
        let _ = rec1_nbd.shutdown().await;
        return Ok(crash1_snap);
    }
    if start_service_stack_with_mocks(&mut rec1_vm, svc, rd, accel, false, false, &[])
        .await
        .is_err()
    {
        let _ = rec1_vm.kill_hard().await;
        let _ = rec1_nbd.shutdown().await;
        return Ok(crash1_snap);
    }
    let _ = rec1_vm.trigger_writeback().await;
    rec1_nbd.freeze();
    let _ = rec1_vm.kill_hard().await;
    let rec1_store = rec1_nbd.shutdown().await?;

    let policy2 = if torn_recovery {
        CrashPolicy::TornWrite4K {
            keep_prob_pct: 100,
            tear_prob_pct: 100,
            pattern: Tear4kPattern::HeadOnly,
        }
    } else {
        CrashPolicy::DropAllUnflushed
    };
    let seed2 = seed.wrapping_mul(0x9e37_79b9).wrapping_add(2);
    let rec_barriers: Vec<&nemesis_nbd::PreFlushBarrier> = rec1_store
        .barriers()
        .iter()
        .filter(|b| !b.volatile_before_flush.is_empty())
        .collect();
    let cut_with_fallback = |dur: &DurableSnapshot, vol: &[nemesis_nbd::VolatileOp]| {
        let out = apply_crash(dur, vol, &policy2, seed2);
        if torn_recovery && out.volatile_ops_torn == 0 {
            apply_crash(dur, vol, &CrashPolicy::DropAllUnflushed, seed2)
        } else {
            out
        }
    };
    let crash2_out = if !rec_barriers.is_empty() {
        let chosen = if torn_recovery {
            let mp: Vec<_> = rec_barriers
                .iter()
                .copied()
                .filter(|b| b.volatile_before_flush.iter().any(|op| op.len > 4096))
                .collect();
            let pool = if !mp.is_empty() { &mp } else { &rec_barriers };
            pool[(seed2 as usize) % pool.len()]
        } else {
            rec_barriers[(seed2 as usize) % rec_barriers.len()]
        };
        cut_with_fallback(&chosen.durable_before_flush, &chosen.volatile_before_flush)
    } else if !rec1_store.volatile_ops().is_empty() {
        cut_with_fallback(rec1_store.durable_snapshot(), rec1_store.volatile_ops())
    } else {
        return Ok(rec1_store.durable_snapshot().clone());
    };
    Ok(crash2_out.snapshot)
}

