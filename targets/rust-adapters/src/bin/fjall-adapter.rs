use fjall::{Database, Keyspace, KeyspaceCreateOptions, KvSeparationOptions, PersistMode};
use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(default)]
struct FjallConfig {
    kv_separation: bool,
    separation_threshold: u32,
    max_memtable_size: u64,
    rotate_every: u64,
    compact_every: u64,
    manual_journal_persist: bool,
    bootstrap_durable: bool,
    use_batch: bool,
}

impl Default for FjallConfig {
    fn default() -> Self {
        Self {
            kv_separation: false,
            separation_threshold: 256,
            max_memtable_size: 8192,
            rotate_every: 4,
            compact_every: 0,
            manual_journal_persist: false,
            bootstrap_durable: false,
            use_batch: true,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<FjallConfig, String> {
    if raw.trim().is_empty() {
        return Ok(FjallConfig::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid fjall config JSON: {e}"))
}

fn ks_opts(cfg: &FjallConfig) -> KeyspaceCreateOptions {
    let mut opts = KeyspaceCreateOptions::default()
        .max_memtable_size(cfg.max_memtable_size)
        .manual_journal_persist(cfg.manual_journal_persist);
    if cfg.kv_separation {
        opts = opts.with_kv_separation(Some(
            KvSeparationOptions::default().separation_threshold(cfg.separation_threshold),
        ));
    }
    opts
}

struct FjallAdapter {
    db: Database,
    ks: Keyspace,
    cfg: FjallConfig,
}

impl NemesisAdapter for FjallAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let db_dir = data_dir.join("fjall_db");

        let db = Database::builder(&db_dir)
            .manual_journal_persist(cfg.manual_journal_persist)
            .open()
            .map_err(|e| format!("fjall open failed: {e}"))?;
        let ks = db
            .keyspace("kv", || ks_opts(&cfg))
            .map_err(|e| format!("fjall keyspace open failed: {e}"))?;

        if cfg.bootstrap_durable {
            db.persist(PersistMode::SyncAll)
                .map_err(|e| format!("fjall bootstrap persist failed: {e}"))?;
            if let Ok(d) = File::open(&db_dir) {
                let _ = d.sync_all();
            }
            if let Ok(d) = File::open(data_dir) {
                let _ = d.sync_all();
            }
        }

        let info = format!(
            "fjall-3.1.13 kv_sep={} memtable={} rotate_every={} compact_every={} batch={}",
            cfg.kv_separation,
            cfg.max_memtable_size,
            cfg.rotate_every,
            cfg.compact_every,
            cfg.use_batch
        );
        Ok((Self { db, ks, cfg }, info))
    }

    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        // Always use an atomic write batch when `delete_key` is present so put+delete never splits across journal entries.
        if self.cfg.use_batch || delete_key.is_some() {
            let mut batch = self.db.batch().durability(Some(PersistMode::SyncAll));
            batch.insert(&self.ks, key, value);
            if let Some(dk) = delete_key {
                batch.remove(&self.ks, dk);
            }
            batch
                .commit()
                .map_err(|e| format!("fjall batch commit seq={seq} failed: {e}"))?;
        } else {
            self.ks
                .insert(key, value)
                .map_err(|e| format!("fjall insert seq={seq} failed: {e}"))?;
            self.db
                .persist(PersistMode::SyncAll)
                .map_err(|e| format!("fjall persist seq={seq} failed: {e}"))?;
        }

        if self.cfg.rotate_every > 0 && seq.is_multiple_of(self.cfg.rotate_every) {
            self.ks
                .rotate_memtable_and_wait()
                .map_err(|e| format!("fjall rotate_memtable seq={seq} failed: {e}"))?;
        }
        if self.cfg.compact_every > 0 && seq.is_multiple_of(self.cfg.compact_every) {
            self.ks
                .major_compact()
                .map_err(|e| format!("fjall major_compact seq={seq} failed: {e}"))?;
        }
        Ok(())
    }

    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
        let cfg = match parse_cfg(config_json) {
            Ok(c) => c,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };
        let db_dir = data_dir.join("fjall_db");
        if !db_dir.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no fjall_db directory yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let db = match Database::builder(&db_dir).open() {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("fjall recovery open failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        if !db.keyspace_exists("kv") {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (recovered empty db, keyspace kv not yet created)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let ks = match db.keyspace("kv", || ks_opts(&cfg)) {
            Ok(k) => k,
            Err(e) => {
                let msg = format!("fjall recovery keyspace open failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        let mut entries = BTreeMap::new();
        for guard in ks.iter() {
            match guard.into_inner() {
                Ok((k_bytes, v_bytes)) => {
                    let k = match String::from_utf8(k_bytes.to_vec()) {
                        Ok(s) => s,
                        Err(e) => {
                            let msg = format!("fjall corrupted non-UTF8 key: {e}");
                            return VerifyOutput {
                                integrity_ok: false,
                                integrity_output: msg.clone(),
                                entries: BTreeMap::new(),
                                error: Some(msg),
                            };
                        }
                    };
                    let v = match String::from_utf8(v_bytes.to_vec()) {
                        Ok(s) => s,
                        Err(e) => {
                            let msg = format!("fjall corrupted non-UTF8 value for {k:?}: {e}");
                            return VerifyOutput {
                                integrity_ok: false,
                                integrity_output: msg.clone(),
                                entries: BTreeMap::new(),
                                error: Some(msg),
                            };
                        }
                    };
                    entries.insert(k, v);
                }
                Err(e) => {
                    let msg = format!("fjall iter/checksum error during recovery read: {e}");
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
            }
        }

        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!(
                "ok (entries={} tables={} blobs={})",
                entries.len(),
                ks.table_count(),
                ks.blob_file_count()
            ),
            entries,
            error: None,
        }
    }
}

fn main() {
    run_adapter::<FjallAdapter>();
}
