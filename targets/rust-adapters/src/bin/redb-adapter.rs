use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use redb::{
    CompactionMode, Database, Durability, ReadableDatabase, ReadableTable, TableDefinition,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

const KV_TABLE: TableDefinition<&str, &str> = TableDefinition::new("kv");

#[derive(Debug, Deserialize)]
#[serde(default)]
struct RedbConfig {
    two_phase_commit: bool,
    quick_repair: bool,
    compact_every: u64,
    compact_full: bool,
    bootstrap_durable: bool,
}

impl Default for RedbConfig {
    fn default() -> Self {
        Self {
            two_phase_commit: false,
            quick_repair: false,
            compact_every: 0,
            compact_full: false,
            bootstrap_durable: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<RedbConfig, String> {
    if raw.trim().is_empty() {
        return Ok(RedbConfig::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid redb config JSON: {e}"))
}

struct RedbAdapter {
    db: Database,
    cfg: RedbConfig,
}

impl NemesisAdapter for RedbAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let db_path = data_dir.join("redb_store.redb");
        let db = Database::create(&db_path).map_err(|e| format!("redb create failed: {e}"))?;

        {
            let mut tx = db
                .begin_write()
                .map_err(|e| format!("redb init begin_write failed: {e}"))?;
            tx.set_durability(Durability::Immediate)
                .map_err(|e| format!("redb init set_durability failed: {e}"))?;
            tx.set_two_phase_commit(cfg.two_phase_commit);
            tx.set_quick_repair(cfg.quick_repair);
            let _ = tx
                .open_table(KV_TABLE)
                .map_err(|e| format!("redb init open_table failed: {e}"))?;
            tx.commit()
                .map_err(|e| format!("redb init commit failed: {e}"))?;
        }

        if cfg.bootstrap_durable {
            if let Ok(f) = File::open(&db_path) {
                let _ = f.sync_all();
            }
            if let Ok(d) = File::open(data_dir) {
                let _ = d.sync_all();
            }
        }

        let info = format!(
            "redb-5.0.1 2pc={} quick_repair={} compact_every={} compact_full={}",
            cfg.two_phase_commit, cfg.quick_repair, cfg.compact_every, cfg.compact_full
        );
        Ok((Self { db, cfg }, info))
    }

    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        let mut tx = self
            .db
            .begin_write()
            .map_err(|e| format!("redb begin_write seq={seq} failed: {e}"))?;
        tx.set_durability(Durability::Immediate)
            .map_err(|e| format!("redb set_durability seq={seq} failed: {e}"))?;
        tx.set_two_phase_commit(self.cfg.two_phase_commit);
        tx.set_quick_repair(self.cfg.quick_repair);
        {
            let mut tbl = tx
                .open_table(KV_TABLE)
                .map_err(|e| format!("redb open_table seq={seq} failed: {e}"))?;
            tbl.insert(key, value)
                .map_err(|e| format!("redb insert seq={seq} failed: {e}"))?;
            if let Some(dk) = delete_key {
                tbl.remove(dk)
                    .map_err(|e| format!("redb remove seq={seq} failed: {e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("redb commit seq={seq} failed: {e}"))?;

        if self.cfg.compact_every > 0 && seq % self.cfg.compact_every == 0 {
            let mode = if self.cfg.compact_full {
                CompactionMode::Maximum
            } else {
                CompactionMode::Balanced
            };
            self.db
                .compact(mode)
                .map_err(|e| format!("redb compact seq={seq} failed: {e}"))?;
        }
        Ok(())
    }

    fn verify(data_dir: &Path, _config_json: &str) -> VerifyOutput {
        let db_path = data_dir.join("redb_store.redb");
        if !db_path.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no redb_store.redb yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let mut db = match Database::open(&db_path) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("redb recovery open failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        let read_all_entries = |database: &Database| -> Result<Option<BTreeMap<String, String>>, String> {
            let rx = database
                .begin_read()
                .map_err(|e| format!("redb begin_read failed: {e}"))?;
            let tbl = match rx.open_table(KV_TABLE) {
                Ok(t) => t,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(e) => return Err(format!("redb open_table kv failed: {e}")),
            };
            let iter = tbl
                .iter()
                .map_err(|e| format!("redb iter failed: {e}"))?;
            let mut map = BTreeMap::new();
            for item in iter {
                let (k, v) = item.map_err(|e| format!("redb table scan error: {e}"))?;
                map.insert(k.value().to_string(), v.value().to_string());
            }
            Ok(Some(map))
        };

        // Read user-visible state BEFORE `check_integrity()` (which can mutate/repair on-disk state!),
        // then run `check_integrity()` and verify post-repair reads match pre-repair reads!
        let pre_entries = match read_all_entries(&db) {
            Ok(m) => m,
            Err(msg) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        let clean = match db.check_integrity() {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("redb check_integrity failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };

        if !clean {
            match read_all_entries(&db) {
                Ok(post_entries) if post_entries != pre_entries => {
                    let msg = format!(
                        "redb check_integrity repaired/altered kv entries (pre={:?} post={:?})",
                        pre_entries.as_ref().map(|m| m.len()),
                        post_entries.as_ref().map(|m| m.len())
                    );
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: pre_entries.unwrap_or_default(),
                        error: Some(msg),
                    };
                }
                Err(msg) => {
                    return VerifyOutput {
                        integrity_ok: false,
                        integrity_output: msg.clone(),
                        entries: BTreeMap::new(),
                        error: Some(msg),
                    };
                }
                Ok(_) => {}
            }
        }

        let Some(entries) = pre_entries else {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: format!("ok (table kv not yet created, clean={clean})"),
                entries: BTreeMap::new(),
                error: None,
            };
        };

        VerifyOutput {
            integrity_ok: true,
            integrity_output: format!(
                "ok (entries={} check_integrity_clean={clean})",
                entries.len()
            ),
            entries,
            error: None,
        }
    }
}

fn main() {
    run_adapter::<RedbAdapter>();
}
