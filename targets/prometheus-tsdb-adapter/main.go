// Nemesis GenericPack adapter for official upstream Prometheus TSDB (v3.17.0 / v0.317.0).
//
// Subcommands:
//   - open --data <dir> [--config <json>]: opens tsdb.DB with tsdb.DefaultOptions(),
//     accepts NDJSON `put` steps on stdin (appending series + samples into WAL and calling
//     db.Head().Truncate(mint) at checkpoint_after_op to run wlog.Checkpoint + h.wal.Truncate).
//   - verify --data <dir> [--config <json>]: opens tsdb.DB cleanly on the crashed disk,
//     checks for any WAL/checkpoint corruption logs or errors, and queries back all active series.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/tsdb"
)

type Config struct {
	WALSegmentSize       int   `json:"wal_segment_size"`
	CheckpointAfterOp    int64 `json:"checkpoint_after_op"`
	CheckpointMint       int64 `json:"checkpoint_mint"`
	CloseAfterCheckpoint bool  `json:"close_after_checkpoint"`
}

func parseConfig(raw string) (Config, error) {
	cfg := Config{
		WALSegmentSize:       32 * 1024,
		CheckpointAfterOp:    5,
		CheckpointMint:       100,
		CloseAfterCheckpoint: true,
	}
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("invalid prometheus config JSON: %w", err)
	}
	return cfg, nil
}

type StepReq struct {
	Cmd       string  `json:"cmd"`
	Seq       uint64  `json:"seq"`
	Key       string  `json:"key"`
	Value     string  `json:"value"`
	DeleteKey *string `json:"delete_key"`
}

type VerifyOutput struct {
	IntegrityOK     bool              `json:"integrity_ok"`
	IntegrityOutput string            `json:"integrity_output"`
	Entries         map[string]string `json:"entries"`
	Error           string            `json:"error,omitempty"`
}

func makeTSDBOpts(cfg Config) *tsdb.Options {
	opts := tsdb.DefaultOptions()
	if cfg.WALSegmentSize > 0 {
		opts.WALSegmentSize = cfg.WALSegmentSize
	}
	// Disable background auto-compaction races so Head.Truncate() is deterministic.
	opts.MinBlockDuration = 2 * 3600 * 1000
	opts.MaxBlockDuration = 2 * 3600 * 1000
	return opts
}

func runOpen(dataDir, configJSON string) error {
	cfg, err := parseConfig(configJSON)
	if err != nil {
		return err
	}
	tsdbDir := filepath.Join(dataDir, "prom_tsdb")
	if err := os.MkdirAll(tsdbDir, 0o755); err != nil {
		return fmt.Errorf("mkdir prom_tsdb: %w", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := tsdb.Open(tsdbDir, logger, nil, makeTSDBOpts(cfg), nil)
	if err != nil {
		return fmt.Errorf("tsdb.Open failed: %w (log: %s)", err, strings.TrimSpace(logBuf.String()))
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(map[string]any{
		"ok":   true,
		"info": fmt.Sprintf("prometheus-tsdb-v3.17.0 wal_seg=%d ckpt_after=%d", cfg.WALSegmentSize, cfg.CheckpointAfterOp),
	}); err != nil {
		return err
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req StepReq
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("bad step JSON: %v", err)})
			continue
		}
		if req.Cmd == "close" {
			_ = enc.Encode(map[string]any{"ok": true})
			return nil
		}
		if req.Cmd != "put" {
			_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("unsupported cmd %q", req.Cmd)})
			continue
		}
		if req.DeleteKey != nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": "prometheus-tsdb-adapter does not support delete_key"})
			continue
		}

		if db == nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("seq=%d db already closed after checkpoint", req.Seq)})
			continue
		}
		app := db.Appender(context.Background())
		ts := int64(req.Seq) * 1000
		lbls := labels.FromStrings("__name__", "nemesis_kv", "k", req.Key, "v", req.Value)
		if _, err := app.Append(0, lbls, ts, float64(req.Seq)); err != nil {
			_ = app.Rollback()
			_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("seq=%d append failed: %v", req.Seq, err)})
			continue
		}
		if err := app.Commit(); err != nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("seq=%d commit failed: %v", req.Seq, err)})
			continue
		}

		// Trigger real Prometheus Head.Truncate(mint) -> wlog.Checkpoint() + h.wal.Truncate()!
		if cfg.CheckpointAfterOp > 0 && int64(req.Seq) == cfg.CheckpointAfterOp {
			if err := db.Head().Truncate(cfg.CheckpointMint); err != nil {
				_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("seq=%d Head.Truncate failed: %v", req.Seq, err)})
				continue
			}
			if cfg.CloseAfterCheckpoint {
				if err := db.Close(); err != nil {
					db = nil
					_ = enc.Encode(map[string]any{"ok": false, "error": fmt.Sprintf("seq=%d db.Close failed: %v", req.Seq, err)})
					continue
				}
				db = nil
			}
		}

		_ = enc.Encode(map[string]any{"ok": true})
	}
	return scanner.Err()
}

func runVerify(dataDir, configJSON string) VerifyOutput {
	cfg, err := parseConfig(configJSON)
	if err != nil {
		return VerifyOutput{IntegrityOK: false, IntegrityOutput: err.Error(), Entries: map[string]string{}, Error: err.Error()}
	}
	tsdbDir := filepath.Join(dataDir, "prom_tsdb")
	if _, err := os.Stat(tsdbDir); os.IsNotExist(err) {
		return VerifyOutput{IntegrityOK: true, IntegrityOutput: "ok (no prom_tsdb yet)", Entries: map[string]string{}}
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	db, err := tsdb.Open(tsdbDir, logger, nil, makeTSDBOpts(cfg), nil)
	if err != nil {
		msg := fmt.Sprintf("tsdb.Open recovery failed: %v (log: %s)", err, strings.TrimSpace(logBuf.String()))
		return VerifyOutput{IntegrityOK: false, IntegrityOutput: msg, Entries: map[string]string{}, Error: msg}
	}
	defer db.Close()

	q, err := db.Querier(0, math.MaxInt64)
	if err != nil {
		msg := fmt.Sprintf("db.Querier failed: %v", err)
		return VerifyOutput{IntegrityOK: false, IntegrityOutput: msg, Entries: map[string]string{}, Error: msg}
	}
	defer q.Close()

	ss := q.Select(context.Background(), false, nil, labels.MustNewMatcher(labels.MatchEqual, "__name__", "nemesis_kv"))
	entries := map[string]string{}
	maxTsByKey := map[string]int64{}
	for ss.Next() {
		s := ss.At()
		lbls := s.Labels()
		k := lbls.Get("k")
		v := lbls.Get("v")
		if k == "" {
			continue
		}
		var maxTs int64 = math.MinInt64
		it := s.Iterator(nil)
		for it.Next() != 0 {
			ts, _ := it.At()
			if ts > maxTs {
				maxTs = ts
			}
		}
		if prevTs, exists := maxTsByKey[k]; !exists || maxTs >= prevTs {
			maxTsByKey[k] = maxTs
			entries[k] = v
		}
	}
	if err := ss.Err(); err != nil {
		msg := fmt.Sprintf("series select failed: %v", err)
		return VerifyOutput{IntegrityOK: false, IntegrityOutput: msg, Entries: map[string]string{}, Error: msg}
	}

	logTxt := strings.TrimSpace(logBuf.String())
	lowerLog := strings.ToLower(logTxt)
	for _, needle := range []string{"corruption", "corrupt", "repairing", "checksum"} {
		if strings.Contains(lowerLog, needle) {
			msg := fmt.Sprintf("WAL/checkpoint corruption during tsdb.Open recovery: %s", logTxt)
			return VerifyOutput{IntegrityOK: false, IntegrityOutput: msg, Entries: entries, Error: msg}
		}
	}

	return VerifyOutput{
		IntegrityOK:     true,
		IntegrityOutput: fmt.Sprintf("ok (prometheus-tsdb-v3.17.0 recovered %d series)", len(entries)),
		Entries:         entries,
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <open|verify> --data <dir> [--config <json>]\n", os.Args[0])
		os.Exit(2)
	}
	mode := os.Args[1]
	fs := flag.NewFlagSet(mode, flag.ExitOnError)
	dataDir := fs.String("data", "/mnt/data", "data directory")
	configJSON := fs.String("config", "", "config JSON")
	_ = fs.Parse(os.Args[2:])

	switch mode {
	case "open":
		if err := runOpen(*dataDir, *configJSON); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error": err.Error()})
			os.Exit(1)
		}
	case "verify":
		out := runVerify(*dataDir, *configJSON)
		_ = json.NewEncoder(os.Stdout).Encode(out)
		if !out.IntegrityOK {
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown mode: %s\n", mode)
		os.Exit(2)
	}
}
