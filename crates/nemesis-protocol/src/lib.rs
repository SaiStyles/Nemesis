use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic control-channel wire version asserted strictly at VM boot.
pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum KvSyncMode {
    NaiveNoFsync,
    NoDirFsync,
    FullFsync,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    #[serde(flatten)]
    pub payload: GuestRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(flatten)]
    pub payload: GuestResponse,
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
        #[serde(default = "default_wal_autocheckpoint")]
        wal_autocheckpoint: i64,
        #[serde(default)]
        bootstrap_durable: bool,
    },
    SqlitePut {
        seq: u64,
        key: String,
        value: String,
        #[serde(default)]
        checkpoint: bool,
    },
    SqliteVerify {
        db: String,
    },
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Fsck {
        #[serde(default = "default_block_dev")]
        device: String,
    },
    /// Push dirty OS page-cache file blocks to /dev/vda via sync_file_range (NO fsync/FLUSH).
    TriggerWriteback,
    Shutdown,
}

fn default_wal_autocheckpoint() -> i64 {
    4
}

fn default_block_dev() -> String {
    "/dev/vda".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyInfo {
    pub protocol_version: u32,
    pub write_cache: String,
    pub mount_ok: bool,
    pub mount_err: Option<String>,
    pub remounted_ro: bool,
    pub ext4_errors_count: u64,
    pub sqlite_version: Option<String>,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorruptFileEntry {
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvVerifyResult {
    pub dir_exists: bool,
    pub integrity_ok: bool,
    pub corrupt_files: Vec<CorruptFileEntry>,
    pub entries: BTreeMap<String, String>,
    pub remounted_ro: bool,
    pub ext4_errors_count: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteVerifyResult {
    pub db_exists: bool,
    pub db_size_bytes: u64,
    pub wal_exists: bool,
    pub shm_exists: bool,
    pub integrity_ok: bool,
    pub integrity_output: String,
    pub entries: BTreeMap<String, String>,
    pub remounted_ro: bool,
    pub ext4_errors_count: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestResponse {
    Ready(ReadyInfo),
    Pong {
        ok: bool,
    },
    Ack {
        ok: bool,
        key: Option<String>,
        seq: Option<u64>,
    },
    KvState(KvVerifyResult),
    SqliteOpened {
        ok: bool,
        journal_mode: String,
        synchronous: String,
    },
    SqliteState(SqliteVerifyResult),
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
        errors: Vec<String>,
    },
    Bye {
        ok: bool,
    },
    Error {
        ok: bool,
        error: String,
    },
}
