use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum KvSyncMode {
    NaiveNoFsync,
    NoDirFsync,
    FullFsync,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum GuestRequest {
    Ping,
    KvPut {
        mode: KvSyncMode,
        key: String,
        value: String,
    },
    KvReadAll,
    SqliteOpen {
        db: String,
        journal_mode: String,
        synchronous: String,
        wal_autocheckpoint: i64,
        bootstrap_durable: bool,
    },
    SqlitePut {
        seq: u64,
        key: String,
        value: String,
        checkpoint: bool,
    },
    SqliteVerify {
        db: String,
    },
    Exec {
        program: String,
        args: Vec<String>,
    },
    Fsck {
        device: String,
    },
    TriggerWriteback,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyInfo {
    pub protocol_version: u32,
    pub write_cache: String,
    pub mount_ok: bool,
    pub mount_err: Option<String>,
    pub sqlite_version: Option<String>,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteVerifyResult {
    pub db_exists: bool,
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestResponse {
    Ready {
        protocol_version: u32,
        write_cache: String,
        mount_ok: bool,
        mount_err: Option<String>,
        sqlite_version: Option<String>,
        uptime_ms: u64,
    },
    Pong {
        ok: bool,
    },
    Ack {
        ok: bool,
        key: Option<String>,
        seq: Option<u64>,
    },
    KvState {
        ok: bool,
        entries: BTreeMap<String, String>,
    },
    SqliteOpened {
        ok: bool,
        journal_mode: String,
        synchronous: String,
    },
    SqliteState {
        ok: bool,
        db_exists: bool,
        integrity_ok: bool,
        integrity_output: String,
        entries: BTreeMap<String, String>,
        error: Option<String>,
    },
    ExecResult {
        ok: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    FsckResult {
        ok: bool,
        exit_code: i32,
        output: String,
    },
    WritebackDone {
        ok: bool,
        files_flushed: usize,
    },
    Bye {
        ok: bool,
    },
    Error {
        ok: bool,
        error: String,
    },
}
