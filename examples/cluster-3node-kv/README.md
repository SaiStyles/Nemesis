# Zero-Adapter 3-Node Cluster Linearizability & Adaptive Hunt Example

Demonstrates testing a 3-node distributed HTTP KV cluster with zero custom Rust adapter code: 20 lines of TOML (`[[cluster.nodes]]` + `[workload.fuzz]`), Porcupine linearizability verification, `<5 KB` `cluster.seed`, offline `--check-history`, 3-attempt `verify-fix`, and adaptive multi-node `nemesis hunt`.

## Variants
- `kv_buggy` (`-DFIXED_MODE=0`): serves follower `GET`s locally (stale reads), falls back to local writes without quorum under partitions (split-brain divergence), and skips `fsync()` (loses writes on power cuts).
- `kv_fixed` (`-DFIXED_MODE=1`): routes all client reads & writes through leader `10.77.0.1` with majority quorum, enforces RFC-1321 MD5 `If-Match` CAS (`412 Precondition Failed`), and checks every `fsync(fd)` + `fsync(dir)` return value.

## Run It (from repo root)
```bash
# 1. Build static Linux x86_64 binaries (`kv_buggy` and `kv_fixed`)
./examples/cluster-3node-kv/build.sh

# 2. Catch split-brain non-linearizability (exits 2, writes <5 KB cluster.seed)
nemesis gate examples/cluster-3node-kv/nemesis-buggy.toml --out-dir /var/tmp/kv3-out --accel auto

# 3. Verify the exact Porcupine witness offline in <5ms (zero VMs, exits 2)
nemesis replay /var/tmp/kv3-out/cluster.seed --check-history

# 4. Inspect the recorded fault schedule & witness history ops
nemesis inspect /var/tmp/kv3-out/cluster.seed --trace

# 5. Live 3-node replay (exits 0 confirming exact reproduction)
nemesis replay /var/tmp/kv3-out/cluster.seed

# 6. Prove the fix across 3 consecutive KVM attempts (exits 0)
nemesis verify-fix /var/tmp/kv3-out/cluster.seed \
  --config examples/cluster-3node-kv/nemesis-buggy.toml \
  --binary examples/cluster-3node-kv/kv_fixed

# 7. Run adaptive UCB1 multi-node cluster hunt (explores split-brain, power-cut-leader,
#    partition-and-cut, asym-partition, fsyncgate-eio, clock-skew + auto diff.json + hunt.html!)
nemesis hunt --config examples/cluster-3node-kv/nemesis-buggy.toml --branches 3 --out /var/tmp/kv3-hunt-buggy
nemesis hunt --config examples/cluster-3node-kv/nemesis-fixed.toml --branches 6 --out /var/tmp/kv3-hunt-fixed
```
