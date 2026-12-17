use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use tantivy::collector::DocSetCollector;
use tantivy::query::AllQuery;
use tantivy::schema::{Schema, Value, STORED, STRING};
use tantivy::{doc, Index, IndexWriter, TantivyDocument, Term};

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum AdapterCmd {
    Put {
        seq: u64,
        key: String,
        value: String,
        #[serde(default)]
        delete_key: Option<String>,
    },
    Close,
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    integrity_ok: bool,
    integrity_output: String,
    entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct TantivyConfig {
    merge_every: u64,
    bootstrap_durable: bool,
}

impl Default for TantivyConfig {
    fn default() -> Self {
        Self {
            merge_every: 4,
            bootstrap_durable: false,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<TantivyConfig, String> {
    if raw.trim().is_empty() {
        return Ok(TantivyConfig::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid tantivy config JSON: {e}"))
}

fn build_schema() -> (Schema, tantivy::schema::Field, tantivy::schema::Field) {
    let mut builder = Schema::builder();
    let k_field = builder.add_text_field("k", STRING | STORED);
    let v_field = builder.add_text_field("v", STORED);
    (builder.build(), k_field, v_field)
}

fn run_open(data_dir: &Path, config_json: &str) -> Result<(), String> {
    let cfg = parse_cfg(config_json)?;
    let idx_dir = data_dir.join("tantivy_idx");
    fs::create_dir_all(&idx_dir).map_err(|e| format!("mkdir tantivy_idx: {e}"))?;

    let (schema, k_field, v_field) = build_schema();
    let index = Index::open_or_create(
        tantivy::directory::MmapDirectory::open(&idx_dir)
            .map_err(|e| format!("MmapDirectory::open failed: {e}"))?,
        schema,
    )
    .map_err(|e| format!("tantivy open_or_create failed: {e}"))?;

    let mut writer: IndexWriter = index
        .writer_with_num_threads(1, 15_000_000)
        .map_err(|e| format!("tantivy writer failed: {e}"))?;

    if cfg.bootstrap_durable {
        writer
            .commit()
            .map_err(|e| format!("tantivy bootstrap commit failed: {e}"))?;
        for p in [idx_dir.as_path(), data_dir] {
            if let Ok(d) = File::open(p) {
                let _ = d.sync_all();
            }
        }
    }

    let info = format!(
        "tantivy-0.27.0 mmap+lz4 merge_every={} bootstrap={}",
        cfg.merge_every, cfg.bootstrap_durable
    );
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", serde_json::json!({"ok": true, "info": info}));
    let _ = stdout.flush();
    drop(stdout);

    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AdapterCmd>(&line) {
            Ok(AdapterCmd::Put {
                seq,
                key,
                value,
                delete_key,
            }) => {
                // Replace semantics: delete any prior doc with key `key`, then add new doc, plus optional delete_key.
                writer.delete_term(Term::from_field_text(k_field, &key));
                if let Some(dk) = delete_key {
                    writer.delete_term(Term::from_field_text(k_field, &dk));
                }
                writer
                    .add_document(doc!(k_field => key, v_field => value))
                    .map_err(|e| format!("add_document seq={seq}: {e}"))?;
                writer
                    .commit()
                    .map_err(|e| format!("commit seq={seq}: {e}"))?;
                if cfg.merge_every > 0 && seq % cfg.merge_every == 0 {
                    let seg_ids = index
                        .searchable_segment_ids()
                        .map_err(|e| format!("searchable_segment_ids seq={seq}: {e}"))?;
                    if seg_ids.len() >= 2 {
                        writer
                            .merge(&seg_ids)
                            .wait()
                            .map_err(|e| format!("merge seq={seq}: {e}"))?;
                    }
                }
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, r#"{{"ok":true}}"#);
                let _ = stdout.flush();
            }
            Ok(AdapterCmd::Close) => {
                let _ = writer.wait_merging_threads();
                break;
            }
            Err(err) => {
                return Err(format!("bad cmd JSON: {err}"));
            }
        }
    }
    Ok(())
}

fn run_verify(data_dir: &Path) -> VerifyOutput {
    let idx_dir = data_dir.join("tantivy_idx");
    if !idx_dir.exists() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (no tantivy_idx dir yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }
    if !idx_dir.join("meta.json").exists() {
        // Detect orphaned segment/data files when meta.json is missing (ignore benign lockfiles).
        let mut orphans = Vec::new();
        if let Ok(rd) = fs::read_dir(&idx_dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name != ".tantivy-meta.lock" && name != ".tantivy-writer.lock" {
                    orphans.push(name);
                }
            }
        }
        if !orphans.is_empty() {
            orphans.sort();
            let msg = format!(
                "orphaned tantivy index files present without meta.json: {:?}",
                orphans
            );
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (no tantivy meta.json yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }

    let index = match Index::open_in_dir(&idx_dir) {
        Ok(i) => i,
        Err(e) => {
            let msg = format!("tantivy Index::open_in_dir failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };

    let schema = index.schema();
    let k_field = match schema.get_field("k") {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("tantivy missing field k: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let v_field = match schema.get_field("v") {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("tantivy missing field v: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };

    let reader = match index.reader() {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("tantivy index.reader() failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let searcher = reader.searcher();
    let doc_addrs = match searcher.search(&AllQuery, &DocSetCollector) {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("tantivy search AllQuery failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };

    let mut entries = BTreeMap::new();
    for doc_addr in doc_addrs {
        let doc: TantivyDocument = match searcher.doc(doc_addr) {
            Ok(d) => d,
            Err(e) => {
                let msg = format!("tantivy doc fetch {:?} failed: {e}", doc_addr);
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };
        let Some(k) = doc.get_first(k_field).and_then(|v| v.as_str()) else {
            let msg = format!("tantivy doc {:?} missing text field k", doc_addr);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        };
        let Some(v) = doc.get_first(v_field).and_then(|v| v.as_str()) else {
            let msg = format!("tantivy doc {:?} missing text field v", doc_addr);
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        };
        if entries.insert(k.to_string(), v.to_string()).is_some() {
            let msg = format!("tantivy duplicate key {k:?} after recovery!");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    }

    let seg_count = index.searchable_segment_ids().map(|s| s.len()).unwrap_or(0);
    VerifyOutput {
        integrity_ok: true,
        integrity_output: format!(
            "ok (tantivy 0.27.0 recovered {} docs across {} segments)",
            entries.len(),
            seg_count
        ),
        entries,
        error: None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <open|verify> --data <dir> [--config <json>]", args[0]);
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let mut data_dir = PathBuf::from("/mnt/data");
    let mut config_json = String::new();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--data" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_json = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    match mode {
        "open" => {
            if let Err(err) = run_open(&data_dir, &config_json) {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{}", serde_json::json!({"ok": false, "error": err}));
                let _ = stdout.flush();
                std::process::exit(1);
            }
        }
        "verify" => {
            let out = run_verify(&data_dir);
            let ok = out.integrity_ok;
            let mut stdout = io::stdout().lock();
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&out).unwrap_or_else(|e| format!(
                    r#"{{"integrity_ok":false,"integrity_output":"json err: {e}","entries":{{}}}}"#
                ))
            );
            let _ = stdout.flush();
            if !ok {
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
