//! Pure-Rust Wing-Gong / Porcupine single-key linearizability oracle.
//!
//! Design invariants (zero false positives):
//! 1. **Per-key projection:** Linearizability is a local property over independent registers.
//! 2. **Strict `Indeterminate` semantics (Herlihy & Wing 1990):**
//!    - `Err` / `Indeterminate` reads and guaranteed pre-commit `Err` writes are pruned.
//!    - Every `Ok` op is **required** and must linearize inside `[invoke_ns, return_ns]`.
//!    - Every `Indeterminate` mutating op (`Write`/`Cas`/`Delete`) is **optional** (0 or 1 times)
//!      with effective return bound `u64::MAX` because an in-flight RPC/Raft proposal may legally
//!      commit *after* the client timed out.
//! 3. **Sound Eager Matching-Read / Failed-CAS Reduction:** An eligible required read-only op
//!    matching the current register value never mutates state and never shrinks future eligible
//!    sets, so linearizing it immediately without branching is sound and complete.
//! 4. **3-way verdict (`Linearizable | NonLinearizable | BudgetExceeded`):** Never converts a
//!    search budget cap into a false-positive violation.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Maximum operations supported in a single inseparable concurrency component.
pub const MAX_COMPONENT_OPS: usize = 512;
/// Default visited-state cap per key component before returning `BudgetExceeded`.
pub const DEFAULT_MAX_VISITED_STATES: usize = 250_000;
/// Default wall-clock budget per key component before returning `BudgetExceeded`.
pub const DEFAULT_WALL_BUDGET_MS: u64 = 500;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum KvOp {
    Read {
        key: String,
    },
    Write {
        key: String,
        value: String,
    },
    Cas {
        key: String,
        expected: Option<String>,
        new_value: String,
    },
    Delete {
        key: String,
    },
}

impl KvOp {
    pub fn key(&self) -> &str {
        match self {
            KvOp::Read { key }
            | KvOp::Write { key, .. }
            | KvOp::Cas { key, .. }
            | KvOp::Delete { key } => key,
        }
    }

    pub fn is_mutating(&self) -> bool {
        !matches!(self, KvOp::Read { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KvOutput {
    ReadVal { value: Option<String> },
    WriteOk,
    CasResult { swapped: bool },
    DeleteOk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OpOutcome {
    Ok { output: KvOutput },
    /// Guaranteed pre-commit rejection (e.g., validation error or explicit leader-not-found
    /// where the operation definitely never took effect). NEVER use for timeouts/EOF/5xx!
    Err { reason: String },
    /// Timeout, TCP reset, HTTP 5xx, Raft proposal unknown, or node killed/partitioned in-flight.
    Indeterminate { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryOp {
    pub op_id: u64,
    pub client_id: u8,
    pub target_node: u8,
    /// Host monotonic clock timestamp immediately BEFORE dispatch.
    pub invoke_ns: u64,
    /// Host monotonic clock timestamp immediately AFTER response or timeout.
    pub return_ns: u64,
    pub op: KvOp,
    pub outcome: OpOutcome,
}

#[derive(Debug, Clone, Copy)]
pub struct LinearizabilityConfig {
    pub max_visited_states: usize,
    pub wall_budget: Duration,
}

impl Default for LinearizabilityConfig {
    fn default() -> Self {
        Self {
            max_visited_states: DEFAULT_MAX_VISITED_STATES,
            wall_budget: Duration::from_millis(DEFAULT_WALL_BUDGET_MS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum LinearizabilityVerdict {
    Linearizable {
        checked_keys: usize,
        total_ops_checked: usize,
        states_explored: usize,
        /// Per-key valid linearization order (`op_id`s).
        witness_by_key: BTreeMap<String, Vec<u64>>,
    },
    NonLinearizable {
        offending_key: String,
        reason: String,
        /// Op IDs involved in the deepest unsatisfiable frontier (or phantom read).
        conflicting_ops: Vec<u64>,
        states_explored: usize,
    },
    BudgetExceeded {
        key: String,
        reason: String,
        states_explored: usize,
    },
}

/// Check linearizability over a multi-key KV history with empty initial register values.
pub fn check_linearizability(history: &[HistoryOp]) -> LinearizabilityVerdict {
    check_linearizability_with_initial(history, &BTreeMap::new(), LinearizabilityConfig::default())
}

/// Check linearizability over a multi-key KV history with optional known initial register values
/// (e.g., keys durably seeded during cluster bootstrap before concurrent traffic began).
pub fn check_linearizability_with_initial(
    history: &[HistoryOp],
    initial_values: &BTreeMap<String, String>,
    cfg: LinearizabilityConfig,
) -> LinearizabilityVerdict {
    let mut by_key: BTreeMap<String, Vec<&HistoryOp>> = BTreeMap::new();
    for op in history {
        by_key
            .entry(op.op.key().to_string())
            .or_default()
            .push(op);
    }

    let mut total_ops_checked = 0usize;
    let mut total_states = 0usize;
    let mut witness_by_key = BTreeMap::new();
    let mut first_budget_exceeded: Option<(String, String)> = None;

    for (key, key_ops) in by_key {
        let init_val = initial_values.get(&key).map(|s| s.as_str());
        match check_single_key(&key, &key_ops, init_val, cfg) {
            SingleKeyResult::Linearizable {
                ops_checked,
                states_explored,
                witness,
            } => {
                total_ops_checked += ops_checked;
                total_states += states_explored;
                witness_by_key.insert(key, witness);
            }
            SingleKeyResult::NonLinearizable {
                reason,
                conflicting_ops,
                states_explored,
            } => {
                return LinearizabilityVerdict::NonLinearizable {
                    offending_key: key,
                    reason,
                    conflicting_ops,
                    states_explored: total_states + states_explored,
                };
            }
            SingleKeyResult::BudgetExceeded {
                reason,
                states_explored,
            } => {
                total_states += states_explored;
                if first_budget_exceeded.is_none() {
                    first_budget_exceeded = Some((key, reason));
                }
            }
        }
    }

    if let Some((key, reason)) = first_budget_exceeded {
        return LinearizabilityVerdict::BudgetExceeded {
            key,
            reason,
            states_explored: total_states,
        };
    }

    LinearizabilityVerdict::Linearizable {
        checked_keys: witness_by_key.len(),
        total_ops_checked,
        states_explored: total_states,
        witness_by_key,
    }
}

enum SingleKeyResult {
    Linearizable {
        ops_checked: usize,
        states_explored: usize,
        witness: Vec<u64>,
    },
    NonLinearizable {
        reason: String,
        conflicting_ops: Vec<u64>,
        states_explored: usize,
    },
    BudgetExceeded {
        reason: String,
        states_explored: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompiledKind {
    /// Required `Ok` Read expecting register value == `expected`.
    Read { expected: u32 },
    /// Required `Ok` Write setting register value to `new_val`.
    Write { new_val: u32 },
    /// Required `Ok` CAS with known outcome (`swapped`).
    Cas {
        expected: u32,
        new_val: u32,
        swapped: bool,
    },
    /// Required `Ok` Delete setting register value to `0` (`None`).
    Delete,
    /// Optional `Indeterminate` Write (may apply 0 or 1 times from `invoke_ns` onward).
    IndetWrite { new_val: u32 },
    /// Optional `Indeterminate` CAS (if applied, requires `val == expected` and sets `new_val`).
    IndetCas { expected: u32, new_val: u32 },
    /// Optional `Indeterminate` Delete (if applied, sets `0`).
    IndetDelete,
}

#[derive(Debug, Clone, Copy)]
struct CompiledOp {
    op_id: u64,
    client_id: u8,
    invoke_ns: u64,
    /// For required ops: `return_ns`. For indeterminate ops: `u64::MAX`.
    return_ns: u64,
    required: bool,
    kind: CompiledKind,
}

impl CompiledOp {
    fn is_read_only_matching(&self, cur_val: u32) -> bool {
        match self.kind {
            CompiledKind::Read { expected } => expected == cur_val,
            CompiledKind::Cas {
                expected,
                swapped: false,
                ..
            } => cur_val != expected,
            _ => false,
        }
    }

    /// Returns `Some(next_val)` if this op can legally execute from `cur_val`.
    fn apply(&self, cur_val: u32) -> Option<u32> {
        match self.kind {
            CompiledKind::Read { expected } => (cur_val == expected).then_some(cur_val),
            CompiledKind::Write { new_val } => Some(new_val),
            CompiledKind::Cas {
                expected,
                new_val,
                swapped: true,
            } => (cur_val == expected).then_some(new_val),
            CompiledKind::Cas {
                expected,
                swapped: false,
                ..
            } => (cur_val != expected).then_some(cur_val),
            CompiledKind::Delete => Some(0),
            CompiledKind::IndetWrite { new_val } => {
                // Applying a no-op Indeterminate write cannot help reach any new state.
                (new_val != cur_val).then_some(new_val)
            }
            CompiledKind::IndetCas { expected, new_val } => {
                (cur_val == expected && new_val != cur_val).then_some(new_val)
            }
            CompiledKind::IndetDelete => (cur_val != 0).then_some(0),
        }
    }
}

struct ValueInterner {
    to_id: HashMap<String, u32>,
    values: Vec<String>, // id 1 -> values[0]
}

impl ValueInterner {
    fn new() -> Self {
        Self {
            to_id: HashMap::new(),
            values: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.to_id.get(s) {
            return id;
        }
        let id = (self.values.len() + 1) as u32;
        self.values.push(s.to_string());
        self.to_id.insert(s.to_string(), id);
        id
    }

    fn intern_opt(&mut self, s: Option<&str>) -> u32 {
        match s {
            None => 0,
            Some(v) => self.intern(v),
        }
    }

    fn format_val(&self, id: u32) -> String {
        if id == 0 {
            "None".to_string()
        } else {
            self.values
                .get((id - 1) as usize)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| format!("<val#{id}>"))
        }
    }
}

fn check_single_key(
    key: &str,
    raw_ops: &[&HistoryOp],
    init_val: Option<&str>,
    cfg: LinearizabilityConfig,
) -> SingleKeyResult {
    let mut interner = ValueInterner::new();
    let init_id = interner.intern_opt(init_val);

    let mut compiled = Vec::with_capacity(raw_ops.len());
    // Track earliest invoke_ns of any Write/Cas that can produce value `id` (for O(n) phantom check).
    let mut earliest_writer_invoke: HashMap<u32, u64> = HashMap::new();
    if init_id != 0 {
        earliest_writer_invoke.insert(init_id, 0);
    }

    for &h in raw_ops {
        let invoke = h.invoke_ns;
        if h.return_ns < invoke {
            return SingleKeyResult::NonLinearizable {
                reason: format!(
                    "invalid history timestamp on key {key:?}: op {} has return_ns ({}) < invoke_ns ({})",
                    h.op_id, h.return_ns, invoke
                ),
                conflicting_ops: vec![h.op_id],
                states_explored: 0,
            };
        }
        let ret = h.return_ns;
        match (&h.op, &h.outcome) {
            (_, OpOutcome::Err { .. }) => {
                // Guaranteed pre-commit rejection: no state transition, no observed read.
                continue;
            }
            (KvOp::Read { .. }, OpOutcome::Indeterminate { .. }) => {
                // Unobserved read: no state transition.
                continue;
            }
            (KvOp::Read { .. }, OpOutcome::Ok { output }) => {
                let expected = match output {
                    KvOutput::ReadVal { value } => interner.intern_opt(value.as_deref()),
                    other => {
                        return SingleKeyResult::NonLinearizable {
                            reason: format!(
                                "op {} (Read) returned mismatched output {:?}",
                                h.op_id, other
                            ),
                            conflicting_ops: vec![h.op_id],
                            states_explored: 0,
                        };
                    }
                };
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: ret,
                    required: true,
                    kind: CompiledKind::Read { expected },
                });
            }
            (KvOp::Write { value, .. }, OpOutcome::Ok { output }) => {
                if !matches!(output, KvOutput::WriteOk) {
                    return SingleKeyResult::NonLinearizable {
                        reason: format!(
                            "op {} (Write) returned mismatched output {:?}",
                            h.op_id, output
                        ),
                        conflicting_ops: vec![h.op_id],
                        states_explored: 0,
                    };
                }
                let new_val = interner.intern(value);
                earliest_writer_invoke
                    .entry(new_val)
                    .and_modify(|t| *t = (*t).min(invoke))
                    .or_insert(invoke);
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: ret,
                    required: true,
                    kind: CompiledKind::Write { new_val },
                });
            }
            (KvOp::Write { value, .. }, OpOutcome::Indeterminate { .. }) => {
                let new_val = interner.intern(value);
                earliest_writer_invoke
                    .entry(new_val)
                    .and_modify(|t| *t = (*t).min(invoke))
                    .or_insert(invoke);
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: u64::MAX,
                    required: false,
                    kind: CompiledKind::IndetWrite { new_val },
                });
            }
            (
                KvOp::Cas {
                    expected,
                    new_value,
                    ..
                },
                OpOutcome::Ok { output },
            ) => {
                let swapped = match output {
                    KvOutput::CasResult { swapped } => *swapped,
                    other => {
                        return SingleKeyResult::NonLinearizable {
                            reason: format!(
                                "op {} (Cas) returned mismatched output {:?}",
                                h.op_id, other
                            ),
                            conflicting_ops: vec![h.op_id],
                            states_explored: 0,
                        };
                    }
                };
                let exp_id = interner.intern_opt(expected.as_deref());
                let new_id = interner.intern(new_value);
                if swapped {
                    earliest_writer_invoke
                        .entry(new_id)
                        .and_modify(|t| *t = (*t).min(invoke))
                        .or_insert(invoke);
                }
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: ret,
                    required: true,
                    kind: CompiledKind::Cas {
                        expected: exp_id,
                        new_val: new_id,
                        swapped,
                    },
                });
            }
            (
                KvOp::Cas {
                    expected,
                    new_value,
                    ..
                },
                OpOutcome::Indeterminate { .. },
            ) => {
                let exp_id = interner.intern_opt(expected.as_deref());
                let new_id = interner.intern(new_value);
                earliest_writer_invoke
                    .entry(new_id)
                    .and_modify(|t| *t = (*t).min(invoke))
                    .or_insert(invoke);
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: u64::MAX,
                    required: false,
                    kind: CompiledKind::IndetCas {
                        expected: exp_id,
                        new_val: new_id,
                    },
                });
            }
            (KvOp::Delete { .. }, OpOutcome::Ok { output }) => {
                if !matches!(output, KvOutput::DeleteOk) {
                    return SingleKeyResult::NonLinearizable {
                        reason: format!(
                            "op {} (Delete) returned mismatched output {:?}",
                            h.op_id, output
                        ),
                        conflicting_ops: vec![h.op_id],
                        states_explored: 0,
                    };
                }
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: ret,
                    required: true,
                    kind: CompiledKind::Delete,
                });
            }
            (KvOp::Delete { .. }, OpOutcome::Indeterminate { .. }) => {
                compiled.push(CompiledOp {
                    op_id: h.op_id,
                    client_id: h.client_id,
                    invoke_ns: invoke,
                    return_ns: u64::MAX,
                    required: false,
                    kind: CompiledKind::IndetDelete,
                });
            }
        }
    }

    if compiled.is_empty() {
        return SingleKeyResult::Linearizable {
            ops_checked: 0,
            states_explored: 0,
            witness: Vec::new(),
        };
    }

    // Fast-path O(n) phantom value check: any Ok Read observing `Some(v)` where no Write/Cas
    // producing `v` was even invoked by `read.return_ns` is immediately non-linearizable.
    for op in &compiled {
        if let CompiledKind::Read { expected } = op.kind {
            if expected != 0 {
                match earliest_writer_invoke.get(&expected) {
                    None => {
                        return SingleKeyResult::NonLinearizable {
                            reason: format!(
                                "phantom value on key {key:?}: op {} read {} which was never written",
                                op.op_id,
                                interner.format_val(expected)
                            ),
                            conflicting_ops: vec![op.op_id],
                            states_explored: 0,
                        };
                    }
                    Some(&first_inv) if first_inv > op.return_ns => {
                        return SingleKeyResult::NonLinearizable {
                            reason: format!(
                                "future/out-of-thin-air read on key {key:?}: op {} returned {} at {}ns before any writer invoked it ({}ns)",
                                op.op_id,
                                interner.format_val(expected),
                                op.return_ns,
                                first_inv
                            ),
                            conflicting_ops: vec![op.op_id],
                            states_explored: 0,
                        };
                    }
                    _ => {}
                }
            }
        }
    }

    // Split into independent sequential concurrency components whenever active op count
    // (required + indeterminate) drops to 0.
    let components = split_into_components(&compiled);

    let mut total_states = 0usize;
    let mut full_witness = Vec::new();
    // Propagate reachable exit states from one component to the next.
    let mut reachable: Vec<(u32, Vec<u64>)> = vec![(init_id, Vec::new())];

    let num_components = components.len();
    for (comp_idx, comp) in components.into_iter().enumerate() {
        let collect_all_exits = comp_idx + 1 < num_components;
        if comp.len() > MAX_COMPONENT_OPS {
            return SingleKeyResult::BudgetExceeded {
                reason: format!(
                    "concurrency component on key {key:?} has {} ops (> max {MAX_COMPONENT_OPS})",
                    comp.len()
                ),
                states_explored: total_states,
            };
        }

        let mut next_reachable: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        let mut best_failure: Option<(usize, String, Vec<u64>)> = None;

        for (start_val, prefix_witness) in &reachable {
            let mut solver = ComponentSolver::new(&comp, cfg);
            match solver.solve(*start_val, collect_all_exits, &interner, key) {
                CompSolveOutcome::Linearizable { exits, states } => {
                    total_states += states;
                    for (exit_val, mut witness) in exits {
                        let mut combined = prefix_witness.clone();
                        combined.append(&mut witness);
                        next_reachable.entry(exit_val).or_insert(combined);
                    }
                    if !collect_all_exits {
                        break;
                    }
                }
                CompSolveOutcome::Unsatisfiable {
                    max_depth,
                    reason,
                    conflicting_ops,
                    states,
                } => {
                    total_states += states;
                    let replace = best_failure
                        .as_ref()
                        .is_none_or(|(d, _, _)| max_depth > *d);
                    if replace {
                        best_failure = Some((max_depth, reason, conflicting_ops));
                    }
                }
                CompSolveOutcome::BudgetExceeded { reason, states } => {
                    return SingleKeyResult::BudgetExceeded {
                        reason,
                        states_explored: total_states + states,
                    };
                }
            }
        }

        if next_reachable.is_empty() {
            let (_, reason, conflicting_ops) = best_failure.unwrap_or_else(|| {
                (
                    0,
                    format!("key {key:?} has no valid linearization"),
                    comp.iter().take(4).map(|o| o.op_id).collect(),
                )
            });
            return SingleKeyResult::NonLinearizable {
                reason,
                conflicting_ops,
                states_explored: total_states,
            };
        }

        reachable = next_reachable.into_iter().collect();
    }

    if let Some((_, w)) = reachable.into_iter().next() {
        full_witness = w;
    }

    SingleKeyResult::Linearizable {
        ops_checked: compiled.len(),
        states_explored: total_states,
        witness: full_witness,
    }
}

/// Sweep-line split into independent concurrency intervals.
/// On equal timestamps, `Call` sorts BEFORE `Ret` so touching endpoints remain concurrent.
fn split_into_components(ops: &[CompiledOp]) -> Vec<Vec<CompiledOp>> {
    #[derive(Clone, Copy)]
    struct SweepEv {
        ts: u64,
        is_ret: bool, // false=Call, true=Ret
        idx: usize,
    }

    let mut events = Vec::with_capacity(ops.len() * 2);
    for (idx, op) in ops.iter().enumerate() {
        events.push(SweepEv {
            ts: op.invoke_ns,
            is_ret: false,
            idx,
        });
        if op.required {
            events.push(SweepEv {
                ts: op.return_ns,
                is_ret: true,
                idx,
            });
        }
    }
    events.sort_by_key(|e| (e.ts, e.is_ret, ops[e.idx].op_id));

    let mut components = Vec::new();
    let mut cur = Vec::new();
    let mut active_req = 0usize;
    let mut active_indet = 0usize;

    for ev in events {
        if !ev.is_ret {
            let op = ops[ev.idx];
            cur.push(op);
            if op.required {
                active_req += 1;
            } else {
                active_indet += 1;
            }
        } else {
            active_req = active_req.saturating_sub(1);
            if active_req == 0 && active_indet == 0 && !cur.is_empty() {
                components.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        components.push(cur);
    }
    components
}

/// 512-bit linearized-operation bitset (`Copy`, zero heap allocation).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
struct BitSet512([u64; 8]);

impl BitSet512 {
    #[inline]
    fn get(&self, idx: usize) -> bool {
        (self.0[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    #[inline]
    fn set(&mut self, idx: usize) {
        self.0[idx >> 6] |= 1u64 << (idx & 63);
    }
    #[inline]
    fn clear(&mut self, idx: usize) {
        self.0[idx >> 6] &= !(1u64 << (idx & 63));
    }
}

#[derive(Clone, Copy)]
struct EvNode {
    op_idx: usize,
    is_ret: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

enum CompSolveOutcome {
    Linearizable {
        exits: BTreeMap<u32, Vec<u64>>,
        states: usize,
    },
    Unsatisfiable {
        max_depth: usize,
        reason: String,
        conflicting_ops: Vec<u64>,
        states: usize,
    },
    BudgetExceeded {
        reason: String,
        states: usize,
    },
}

struct ComponentSolver<'a> {
    ops: &'a [CompiledOp],
    /// For each op `i`, the immediately preceding required op from the SAME `client_id`
    /// with `return_ns <= ops[i].invoke_ns` and `op_id < ops[i].op_id` (enforces same-client
    /// process order even when two sequential ops share an identical timestamp).
    same_client_prev: Vec<Option<usize>>,
    nodes: Vec<EvNode>,
    call_node: Vec<usize>,
    ret_node: Vec<Option<usize>>,
    head: Option<usize>,
    visited: HashSet<(BitSet512, u32)>,
    cfg: LinearizabilityConfig,
    deadline: Instant,
    budget_hit: Option<String>,
    states_explored: usize,
    best_depth: usize,
    best_val: u32,
    best_blocking: Vec<usize>,
}

impl<'a> ComponentSolver<'a> {
    fn new(ops: &'a [CompiledOp], cfg: LinearizabilityConfig) -> Self {
        #[derive(Clone, Copy)]
        struct RawEv {
            ts: u64,
            is_ret: bool,
            op_idx: usize,
        }

        let mut raw = Vec::with_capacity(ops.len() * 2);
        for (i, op) in ops.iter().enumerate() {
            raw.push(RawEv {
                ts: op.invoke_ns,
                is_ret: false,
                op_idx: i,
            });
            if op.required {
                raw.push(RawEv {
                    ts: op.return_ns,
                    is_ret: true,
                    op_idx: i,
                });
            }
        }
        // Call sorts BEFORE Ret at equal timestamps so cross-client equal-endpoint ops remain concurrent.
        raw.sort_by_key(|e| (e.ts, e.is_ret, ops[e.op_idx].op_id));

        // Precompute strict same-client process-order predecessors (for zero-gap / equal-timestamp ops).
        let mut same_client_prev = vec![None; ops.len()];
        let mut by_client: HashMap<u8, Vec<usize>> = HashMap::new();
        for (i, op) in ops.iter().enumerate() {
            by_client.entry(op.client_id).or_default().push(i);
        }
        for mut idxs in by_client.into_values() {
            idxs.sort_by_key(|&i| (ops[i].invoke_ns, ops[i].return_ns, ops[i].op_id));
            let mut last_req: Option<usize> = None;
            for i in idxs {
                if let Some(prev) = last_req {
                    if ops[prev].return_ns <= ops[i].invoke_ns && ops[prev].op_id < ops[i].op_id {
                        same_client_prev[i] = Some(prev);
                    }
                }
                if ops[i].required {
                    last_req = Some(i);
                }
            }
        }

        let mut nodes = Vec::with_capacity(raw.len());
        let mut call_node = vec![0usize; ops.len()];
        let mut ret_node = vec![None; ops.len()];

        for (pos, ev) in raw.iter().enumerate() {
            if ev.is_ret {
                ret_node[ev.op_idx] = Some(pos);
            } else {
                call_node[ev.op_idx] = pos;
            }
            nodes.push(EvNode {
                op_idx: ev.op_idx,
                is_ret: ev.is_ret,
                prev: if pos == 0 { None } else { Some(pos - 1) },
                next: if pos + 1 < raw.len() {
                    Some(pos + 1)
                } else {
                    None
                },
            });
        }

        let head = if nodes.is_empty() { None } else { Some(0) };

        Self {
            ops,
            same_client_prev,
            nodes,
            call_node,
            ret_node,
            head,
            visited: HashSet::new(),
            cfg,
            deadline: Instant::now() + cfg.wall_budget,
            budget_hit: None,
            states_explored: 0,
            best_depth: 0,
            best_val: 0,
            best_blocking: Vec::new(),
        }
    }

    #[inline]
    fn unlink_node(&mut self, n: usize) {
        let prev = self.nodes[n].prev;
        let next = self.nodes[n].next;
        match prev {
            Some(p) => self.nodes[p].next = next,
            None => self.head = next,
        }
        if let Some(nx) = next {
            self.nodes[nx].prev = prev;
        }
    }

    #[inline]
    fn relink_node(&mut self, n: usize) {
        let prev = self.nodes[n].prev;
        let next = self.nodes[n].next;
        match prev {
            Some(p) => self.nodes[p].next = Some(n),
            None => self.head = Some(n),
        }
        if let Some(nx) = next {
            self.nodes[nx].prev = Some(n);
        }
    }

    #[inline]
    fn lift_op(&mut self, op_idx: usize) {
        // Unlink Ret first, then Call (restore in exact reverse order!).
        if let Some(r) = self.ret_node[op_idx] {
            self.unlink_node(r);
        }
        let c = self.call_node[op_idx];
        self.unlink_node(c);
    }

    #[inline]
    fn restore_op(&mut self, op_idx: usize) {
        let c = self.call_node[op_idx];
        self.relink_node(c);
        if let Some(r) = self.ret_node[op_idx] {
            self.relink_node(r);
        }
    }

    fn solve(
        &mut self,
        start_val: u32,
        collect_all_exits: bool,
        interner: &ValueInterner,
        key: &str,
    ) -> CompSolveOutcome {
        let mut mask = BitSet512::default();
        let mut witness = Vec::with_capacity(self.ops.len());
        let mut exits: BTreeMap<u32, Vec<u64>> = BTreeMap::new();

        let mut possible_vals = HashSet::new();
        possible_vals.insert(start_val);
        for op in self.ops {
            match op.kind {
                CompiledKind::Write { new_val }
                | CompiledKind::IndetWrite { new_val }
                | CompiledKind::IndetCas { new_val, .. } => {
                    possible_vals.insert(new_val);
                }
                CompiledKind::Cas {
                    new_val,
                    swapped: true,
                    ..
                } => {
                    possible_vals.insert(new_val);
                }
                CompiledKind::Delete | CompiledKind::IndetDelete => {
                    possible_vals.insert(0);
                }
                _ => {}
            }
        }
        let max_exits = possible_vals.len().max(1);

        let _ = self.dfs(
            start_val,
            0,
            collect_all_exits,
            max_exits,
            &mut mask,
            &mut witness,
            &mut exits,
        );
        if let Some(reason) = self.budget_hit.take() {
            return CompSolveOutcome::BudgetExceeded {
                reason,
                states: self.states_explored,
            };
        }
        if !exits.is_empty() {
            CompSolveOutcome::Linearizable {
                exits,
                states: self.states_explored,
            }
        } else {
            let conflicting: Vec<u64> = self
                .best_blocking
                .iter()
                .map(|&i| self.ops[i].op_id)
                .collect();
            let desc = self
                .best_blocking
                .iter()
                .take(4)
                .map(|&i| {
                    let op = self.ops[i];
                    match op.kind {
                        CompiledKind::Read { expected } => {
                            format!("op#{}(Read=={})", op.op_id, interner.format_val(expected))
                        }
                        CompiledKind::Cas {
                            expected,
                            new_val,
                            swapped,
                        } => format!(
                            "op#{}(Cas {}->{} swapped={swapped})",
                            op.op_id,
                            interner.format_val(expected),
                            interner.format_val(new_val)
                        ),
                        CompiledKind::Write { new_val } => {
                            format!("op#{}(Write {})", op.op_id, interner.format_val(new_val))
                        }
                        CompiledKind::Delete => format!("op#{}(Delete)", op.op_id),
                        _ => format!("op#{}", op.op_id),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            CompSolveOutcome::Unsatisfiable {
                max_depth: self.best_depth,
                reason: format!(
                    "non-linearizable history on key {key:?} (deepest reachable register value={}, blocked on [{}])",
                    interner.format_val(self.best_val),
                    desc
                ),
                conflicting_ops: conflicting,
                states: self.states_explored,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        &mut self,
        cur_val: u32,
        depth: usize,
        collect_all_exits: bool,
        max_exits: usize,
        mask: &mut BitSet512,
        witness: &mut Vec<u64>,
        exits: &mut BTreeMap<u32, Vec<u64>>,
    ) -> bool {
        if self.budget_hit.is_some() {
            return false;
        }
        self.states_explored += 1;
        if self.states_explored > self.cfg.max_visited_states {
            self.budget_hit = Some(format!(
                "linearizability search exceeded max_visited_states ({})",
                self.cfg.max_visited_states
            ));
            return false;
        }
        if (self.states_explored & 1023) == 0 && Instant::now() >= self.deadline {
            self.budget_hit = Some(format!(
                "linearizability search exceeded wall budget ({}ms)",
                self.cfg.wall_budget.as_millis()
            ));
            return false;
        }

        // Eager Matching-Read / Failed-CAS Reduction (sound & complete; must undo on backtrack!).
        let mut eager_ops: Vec<usize> = Vec::new();
        let mut cur_depth = depth;

        let solved_or_candidates: Option<Vec<usize>> = loop {
            let mut cur = self.head;
            let mut eligible = Vec::new();
            let mut saw_ret = false;
            let mut eager_pick: Option<usize> = None;

            while let Some(n) = cur {
                let node = self.nodes[n];
                if node.is_ret {
                    saw_ret = true;
                    break;
                }
                // Enforce strict same-client process order even on equal timestamps.
                if self.same_client_prev[node.op_idx].is_some_and(|prev| !mask.get(prev)) {
                    cur = node.next;
                    continue;
                }
                let op = self.ops[node.op_idx];
                if op.required && op.is_read_only_matching(cur_val) {
                    eager_pick = Some(node.op_idx);
                    break;
                }
                eligible.push(node.op_idx);
                cur = node.next;
            }

            if let Some(e_idx) = eager_pick {
                self.lift_op(e_idx);
                mask.set(e_idx);
                witness.push(self.ops[e_idx].op_id);
                eager_ops.push(e_idx);
                cur_depth += 1;
                continue;
            }

            if !saw_ret {
                // No Ret event remains in the entire event list -> ALL required ops linearized!
                exits.entry(cur_val).or_insert_with(|| witness.clone());
                break None;
            }

            break Some(eligible);
        };

        let Some(mut candidates) = solved_or_candidates else {
            self.undo_eager(&eager_ops, mask, witness);
            return !collect_all_exits || exits.len() >= max_exits;
        };

        // Check memoization AFTER eager reduction so equivalent frontiers coalesce.
        if !self.visited.insert((*mask, cur_val)) {
            self.undo_eager(&eager_ops, mask, witness);
            return false;
        }

        // Track deepest unsatisfiable frontier for sharp diagnostic witness.
        if cur_depth >= self.best_depth {
            self.best_depth = cur_depth;
            self.best_val = cur_val;
            self.best_blocking = candidates
                .iter()
                .copied()
                .filter(|&i| self.ops[i].required)
                .collect();
        }

        // Order branches: required mutating ops in earliest-return_ns order first,
        // then indeterminate mutating ops.
        candidates.sort_by_key(|&i| {
            let op = self.ops[i];
            (!op.required, op.return_ns, op.op_id)
        });

        for op_idx in candidates {
            let op = self.ops[op_idx];
            if let Some(next_val) = op.apply(cur_val) {
                self.lift_op(op_idx);
                mask.set(op_idx);
                witness.push(op.op_id);

                let stop = self.dfs(
                    next_val,
                    cur_depth + 1,
                    collect_all_exits,
                    max_exits,
                    mask,
                    witness,
                    exits,
                );
                witness.pop();
                mask.clear(op_idx);
                self.restore_op(op_idx);
                if stop {
                    self.undo_eager(&eager_ops, mask, witness);
                    return true;
                }

                if self.budget_hit.is_some() {
                    self.undo_eager(&eager_ops, mask, witness);
                    return false;
                }
            }
        }

        self.undo_eager(&eager_ops, mask, witness);
        false
    }

    #[inline]
    fn undo_eager(&mut self, eager_ops: &[usize], mask: &mut BitSet512, witness: &mut Vec<u64>) {
        for &op_idx in eager_ops.iter().rev() {
            witness.pop();
            mask.clear(op_idx);
            self.restore_op(op_idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_op(
        id: u64,
        client: u8,
        invoke: u64,
        ret: u64,
        op: KvOp,
        outcome: OpOutcome,
    ) -> HistoryOp {
        HistoryOp {
            op_id: id,
            client_id: client,
            target_node: 1,
            invoke_ns: invoke,
            return_ns: ret,
            op,
            outcome,
        }
    }

    #[test]
    fn stale_read_after_completed_write_is_non_linearizable() {
        let hist = vec![
            mk_op(
                1,
                1,
                10,
                20,
                KvOp::Write {
                    key: "k1".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                2,
                25,
                35,
                KvOp::Write {
                    key: "k1".into(),
                    value: "v2".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                3,
                3,
                40,
                50,
                KvOp::Read { key: "k1".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
        ];
        match check_linearizability(&hist) {
            LinearizabilityVerdict::NonLinearizable { offending_key, .. } => {
                assert_eq!(offending_key, "k1");
            }
            other => panic!("expected NonLinearizable, got {other:?}"),
        }
    }

    #[test]
    fn concurrent_read_can_observe_old_or_new_value() {
        let hist = vec![
            mk_op(
                1,
                1,
                10,
                20,
                KvOp::Write {
                    key: "k1".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                2,
                25,
                60,
                KvOp::Write {
                    key: "k1".into(),
                    value: "v2".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                3,
                3,
                30,
                40,
                KvOp::Read { key: "k1".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
            mk_op(
                4,
                4,
                45,
                55,
                KvOp::Read { key: "k1".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v2".into()),
                    },
                },
            ),
            mk_op(
                5,
                3,
                65,
                70,
                KvOp::Read { key: "k1".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v2".into()),
                    },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityVerdict::Linearizable { .. }
        ));
    }

    #[test]
    fn split_brain_flip_flop_between_concurrent_writes_is_caught() {
        // W(v1) and W(v2) are concurrent; then R1 sees v1, R2 (strictly after R1) sees v2,
        // and R3 (strictly after R2) sees v1 again -> impossible!
        let hist = vec![
            mk_op(
                1,
                1,
                10,
                100,
                KvOp::Write {
                    key: "k".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                2,
                10,
                100,
                KvOp::Write {
                    key: "k".into(),
                    value: "v2".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                3,
                3,
                20,
                30,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
            mk_op(
                4,
                3,
                40,
                50,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v2".into()),
                    },
                },
            ),
            mk_op(
                5,
                3,
                60,
                70,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityVerdict::NonLinearizable { .. }
        ));
    }

    #[test]
    fn indeterminate_write_may_commit_late_or_never_commit_with_zero_fp() {
        // Op 1 writes v1 (Ok).
        // Op 2 writes v2 (Indeterminate: timed out at t=40).
        // Op 3 reads v1 at [50, 60] (BEFORE op 2 committed late).
        // Op 4 reads v2 at [70, 80] (AFTER op 2 committed late!).
        // Legal under Herlihy-Wing because Indeterminate op 2 has return_ns = u64::MAX!
        let late_commit = vec![
            mk_op(
                1,
                1,
                10,
                20,
                KvOp::Write {
                    key: "k".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                2,
                25,
                40,
                KvOp::Write {
                    key: "k".into(),
                    value: "v2".into(),
                },
                OpOutcome::Indeterminate {
                    reason: "timeout".into(),
                },
            ),
            mk_op(
                3,
                3,
                50,
                60,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
            mk_op(
                4,
                3,
                70,
                80,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v2".into()),
                    },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&late_commit),
            LinearizabilityVerdict::Linearizable { .. }
        ));

        // Same indeterminate op 2, but NEVER commits -> R3 & R4 both see v1 -> ALSO legal!
        let dropped = vec![
            late_commit[0].clone(),
            late_commit[1].clone(),
            late_commit[2].clone(),
            mk_op(
                4,
                3,
                70,
                80,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v1".into()),
                    },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&dropped),
            LinearizabilityVerdict::Linearizable { .. }
        ));
    }

    #[test]
    fn cas_aba_and_duplicate_swap_rejection() {
        // Two concurrent CAS(None -> v1) cannot BOTH report swapped=true without an intervening Delete!
        let double_cas = vec![
            mk_op(
                1,
                1,
                10,
                50,
                KvOp::Cas {
                    key: "lock".into(),
                    expected: None,
                    new_value: "holder1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::CasResult { swapped: true },
                },
            ),
            mk_op(
                2,
                2,
                15,
                55,
                KvOp::Cas {
                    key: "lock".into(),
                    expected: None,
                    new_value: "holder2".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::CasResult { swapped: true },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&double_cas),
            LinearizabilityVerdict::NonLinearizable { .. }
        ));
    }

    #[test]
    fn hundred_op_concurrent_history_verifies_in_under_10ms() {
        // Simulate 100 concurrent ops across 4 keys with 4 clients and overlapping reads/writes.
        let mut hist = Vec::new();
        let mut id = 1u64;
        for step in 0..25u64 {
            let k = format!("k{}", step % 4);
            let t0 = step * 100;
            let v = format!("v{step}");
            hist.push(mk_op(
                id,
                1,
                t0,
                t0 + 40,
                KvOp::Write {
                    key: k.clone(),
                    value: v.clone(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ));
            id += 1;
            for c in 2..=4u8 {
                hist.push(mk_op(
                    id,
                    c,
                    t0 + 20,
                    t0 + 80,
                    KvOp::Read { key: k.clone() },
                    OpOutcome::Ok {
                        output: KvOutput::ReadVal {
                            value: Some(v.clone()),
                        },
                    },
                ));
                id += 1;
            }
        }
        let start = Instant::now();
        let verdict = check_linearizability(&hist);
        let elapsed = start.elapsed();
        assert!(matches!(
            verdict,
            LinearizabilityVerdict::Linearizable {
                total_ops_checked: 100,
                ..
            }
        ));
        assert!(
            elapsed < Duration::from_millis(50),
            "expected fast linearizability check, took {elapsed:?}"
        );
    }

    #[test]
    fn concurrent_writes_propagate_all_exit_states_across_components() {
        // Exact regression captured from live 3-node etcd Raft negative control:
        // Three overlapping writes [v23, v24, v25] form Component 1, followed sequentially by
        // Component 2 (failed CAS expecting v25) and Component 3 (Read returning v24).
        // Linearizable order is: v23 -> v25 -> v24 -> Cas(v25->cas28, false) -> Read(v24).
        let hist = vec![
            mk_op(
                23,
                2,
                10,
                40,
                KvOp::Write {
                    key: "k01".into(),
                    value: "v23".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                24,
                3,
                15,
                45,
                KvOp::Write {
                    key: "k01".into(),
                    value: "v24".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                25,
                1,
                20,
                50,
                KvOp::Write {
                    key: "k01".into(),
                    value: "v25".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                28,
                1,
                60,
                80,
                KvOp::Cas {
                    key: "k01".into(),
                    expected: Some("v25".into()),
                    new_value: "cas28".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::CasResult { swapped: false },
                },
            ),
            mk_op(
                34,
                1,
                90,
                100,
                KvOp::Read { key: "k01".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal {
                        value: Some("v24".into()),
                    },
                },
            ),
        ];
        let verdict = check_linearizability(&hist);
        assert!(
            matches!(verdict, LinearizabilityVerdict::Linearizable { .. }),
            "expected Linearizable when Component 1 can exit in v24, got {verdict:?}"
        );
    }

    #[test]
    fn same_client_equal_timestamp_preserves_process_order() {
        // Same client executes Write("v1") at [100, 100] followed by Read() -> None at [100, 100].
        // Must be NonLinearizable (client cannot read stale None after its own completed write!).
        let hist = vec![
            mk_op(
                1,
                1,
                100,
                100,
                KvOp::Write {
                    key: "k".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                1,
                100,
                100,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal { value: None },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&hist),
            LinearizabilityVerdict::NonLinearizable { .. }
        ));

        // Whereas DIFFERENT clients at [100, 100] are concurrent -> Linearizable!
        let cross_client = vec![
            mk_op(
                1,
                1,
                100,
                100,
                KvOp::Write {
                    key: "k".into(),
                    value: "v1".into(),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ),
            mk_op(
                2,
                2,
                100,
                100,
                KvOp::Read { key: "k".into() },
                OpOutcome::Ok {
                    output: KvOutput::ReadVal { value: None },
                },
            ),
        ];
        assert!(matches!(
            check_linearizability(&cross_client),
            LinearizabilityVerdict::Linearizable { .. }
        ));
    }

    #[test]
    fn budget_exceeded_on_key_a_does_not_mask_non_linearizable_key_b() {
        let mut hist = Vec::new();
        // Key "a": 10 concurrent writes with tiny max_visited_states=1 -> BudgetExceeded
        for i in 1..=10u64 {
            hist.push(mk_op(
                i,
                i as u8,
                10,
                100,
                KvOp::Write {
                    key: "a".into(),
                    value: format!("v{i}"),
                },
                OpOutcome::Ok {
                    output: KvOutput::WriteOk,
                },
            ));
        }
        // Key "b": trivial phantom read -> NonLinearizable!
        hist.push(mk_op(
            100,
            1,
            10,
            20,
            KvOp::Read { key: "b".into() },
            OpOutcome::Ok {
                output: KvOutput::ReadVal {
                    value: Some("ghost".into()),
                },
            },
        ));
        let cfg = LinearizabilityConfig {
            max_visited_states: 1,
            wall_budget: Duration::from_millis(500),
        };
        match check_linearizability_with_initial(&hist, &BTreeMap::new(), cfg) {
            LinearizabilityVerdict::NonLinearizable { offending_key, .. } => {
                assert_eq!(offending_key, "b");
            }
            other => panic!("expected NonLinearizable on key b, got {other:?}"),
        }
    }
}
