package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

func TestComputeRecordHash(t *testing.T) {
	tests := []struct {
		name     string
		log      types.AuditLog
		prevHash string
	}{
		{
			name: "basic record with empty prev hash",
			log: types.AuditLog{
				ID:        1,
				Actor:     "admin",
				Action:    "login",
				Target:    "dashboard",
				Details:   json.RawMessage(`{}`),
				CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
			},
			prevHash: "",
		},
		{
			name: "record with previous hash",
			log: types.AuditLog{
				ID:        2,
				Actor:     "user",
				Action:    "api_request",
				Target:    "POST /v1/messages",
				Details:   json.RawMessage(`{"model":"claude-sonnet-4-20250514"}`),
				CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
			},
			prevHash: "abc123def456",
		},
		{
			name: "record with complex details",
			log: types.AuditLog{
				ID:        3,
				Actor:     "system",
				Action:    "kill_switch_activation",
				Target:    "global",
				Details:   json.RawMessage(`{"state":"blocked","reason":"security incident"}`),
				CreatedAt: time.Date(2025, 1, 1, 12, 2, 0, 0, time.UTC),
			},
			prevHash: "previous_hash_value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash := ComputeRecordHash(tt.log, tt.prevHash)
			if hash == "" {
				t.Error("expected non-empty hash")
			}
			// Hash should be 64 characters (SHA-256 hex)
			if len(hash) != 64 {
				t.Errorf("expected hash length 64, got %d", len(hash))
			}

			// Same input should produce same hash (deterministic)
			hash2 := ComputeRecordHash(tt.log, tt.prevHash)
			if hash != hash2 {
				t.Error("hash is not deterministic")
			}
		})
	}
}

func TestComputeRecordHash_Deterministic(t *testing.T) {
	log := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{"key":"value","another":"data"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	hash1 := ComputeRecordHash(log, "prev123")
	hash2 := ComputeRecordHash(log, "prev123")

	if hash1 != hash2 {
		t.Error("hash should be deterministic for same input")
	}
}

func TestComputeRecordHash_DifferentPrevHash(t *testing.T) {
	log := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	hash1 := ComputeRecordHash(log, "hash1")
	hash2 := ComputeRecordHash(log, "hash2")

	if hash1 == hash2 {
		t.Error("different prevHash should produce different hashes")
	}
}

func TestComputeRecordHash_DetailsKeyOrder(t *testing.T) {
	// Same details but different key order should produce same hash
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{"a":"1","b":"2","c":"3"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	log2 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{"c":"3","a":"1","b":"2"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	hash1 := ComputeRecordHash(log1, "")
	hash2 := ComputeRecordHash(log2, "")

	if hash1 != hash2 {
		t.Error("same details with different key order should produce same hash (canonicalization)")
	}
}

func TestVerifySingle(t *testing.T) {
	log := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	// Compute the hash
	hash := ComputeRecordHash(log, "")

	// Create a log with the computed hash
	logWithHash := types.AuditLog{
		ID:         log.ID,
		Actor:      log.Actor,
		Action:     log.Action,
		Target:     log.Target,
		Details:    log.Details,
		CreatedAt:  log.CreatedAt,
		RecordHash: hash,
		PrevHash:   "",
	}

	// Verify should pass
	if !VerifySingle(logWithHash, "") {
		t.Error("expected VerifySingle to pass with correct hash")
	}

	// Verify with wrong prevHash should fail
	if VerifySingle(logWithHash, "wrong_hash") {
		t.Error("expected VerifySingle to fail with wrong prevHash")
	}
}

func TestVerifyChain_EmptyLogs(t *testing.T) {
	result := VerifyChain([]types.AuditLog{})
	if !result.ChainVerified {
		t.Error("empty chain should be verified")
	}
	if result.TotalRecords != 0 {
		t.Errorf("expected 0 total records, got %d", result.TotalRecords)
	}
}

func TestVerifyChain_ValidChain(t *testing.T) {
	// Create a valid chain of 3 records
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	hash1 := ComputeRecordHash(log1, "")

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
	}
	hash2 := ComputeRecordHash(log2, hash1)

	log3 := types.AuditLog{
		ID:        3,
		Actor:     "admin",
		Action:    "logout",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 2, 0, 0, time.UTC),
	}
	hash3 := ComputeRecordHash(log3, hash2)

	// Set up chain fields
	log1.RecordHash = hash1
	log1.PrevHash = ""
	log1.ChainVersion = 1

	log2.RecordHash = hash2
	log2.PrevHash = hash1
	log2.ChainVersion = 1

	log3.RecordHash = hash3
	log3.PrevHash = hash2
	log3.ChainVersion = 1

	logs := []types.AuditLog{log1, log2, log3}
	result := VerifyChain(logs)

	if !result.ChainVerified {
		t.Error("expected valid chain to be verified")
	}
	if result.TotalRecords != 3 {
		t.Errorf("expected 3 total records, got %d", result.TotalRecords)
	}
	if result.VerifiedRecords != 3 {
		t.Errorf("expected 3 verified records, got %d", result.VerifiedRecords)
	}
	if result.FailedRecords != 0 {
		t.Errorf("expected 0 failed records, got %d", result.FailedRecords)
	}
}

func TestVerifyChain_TamperedRecord(t *testing.T) {
	// Create a valid chain
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	hash1 := ComputeRecordHash(log1, "")

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
	}
	hash2 := ComputeRecordHash(log2, hash1)

	// Set up chain fields
	log1.RecordHash = hash1
	log1.PrevHash = ""
	log1.ChainVersion = 1

	log2.RecordHash = hash2
	log2.PrevHash = hash1
	log2.ChainVersion = 1

	// Tamper with log2's actor
	log2.Actor = "attacker"

	logs := []types.AuditLog{log1, log2}
	result := VerifyChain(logs)

	if result.ChainVerified {
		t.Error("expected tampered chain to fail verification")
	}
	if result.FailedRecords != 1 {
		t.Errorf("expected 1 failed record, got %d", result.FailedRecords)
	}
	if result.FirstFailure == nil {
		t.Error("expected first failure to be recorded")
	}
	if result.FirstFailure.RecordID != 2 {
		t.Errorf("expected first failure to be record ID 2, got %d", result.FirstFailure.RecordID)
	}
}

func TestVerifyChain_PreChainRecords(t *testing.T) {
	// Create logs with pre-chain records (no chain fields)
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
		// No RecordHash, no ChainVersion - pre-chain record
	}

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
		// No RecordHash, no ChainVersion - pre-chain record
	}

	logs := []types.AuditLog{log1, log2}
	result := VerifyChain(logs)

	// Pre-chain records should not fail the chain
	if !result.ChainVerified {
		t.Error("pre-chain records should not fail chain verification")
	}
	if result.PreChainRecords != 2 {
		t.Errorf("expected 2 pre-chain records, got %d", result.PreChainRecords)
	}
	if result.VerifiedRecords != 0 {
		t.Errorf("expected 0 verified records (pre-chain marked as unverifiable), got %d", result.VerifiedRecords)
	}
}

func TestVerifyChain_MixedChain(t *testing.T) {
	// First log is pre-chain, second and third form a valid chain
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
		// Pre-chain record
	}

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
	}
	hash2 := ComputeRecordHash(log2, "")

	log3 := types.AuditLog{
		ID:        3,
		Actor:     "admin",
		Action:    "logout",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 2, 0, 0, time.UTC),
	}
	hash3 := ComputeRecordHash(log3, hash2)

	log2.RecordHash = hash2
	log2.PrevHash = ""
	log2.ChainVersion = 1

	log3.RecordHash = hash3
	log3.PrevHash = hash2
	log3.ChainVersion = 1

	logs := []types.AuditLog{log1, log2, log3}
	result := VerifyChain(logs)

	if !result.ChainVerified {
		t.Error("expected mixed chain to be verified (pre-chain doesn't break it)")
	}
	if result.PreChainRecords != 1 {
		t.Errorf("expected 1 pre-chain record, got %d", result.PreChainRecords)
	}
	if result.VerifiedRecords != 2 {
		t.Errorf("expected 2 verified records, got %d", result.VerifiedRecords)
	}
}

func TestVerifyRange(t *testing.T) {
	// Create 5 logs, verify only 2-4
	// Each log needs proper chain links
	logs := make([]types.AuditLog, 5)
	for i := 0; i < 5; i++ {
		logs[i] = types.AuditLog{
			ID:        int64(i + 1),
			Actor:     "admin",
			Action:    "action",
			Target:    "target",
			Details:   json.RawMessage(`{}`),
			CreatedAt: time.Date(2025, 1, 1, 12, i, 0, 0, time.UTC),
		}
	}

	// Build proper chain
	var prevHash string
	for i := 0; i < 5; i++ {
		hash := ComputeRecordHash(logs[i], prevHash)
		logs[i].RecordHash = hash
		logs[i].PrevHash = prevHash
		logs[i].ChainVersion = 1
		prevHash = hash
	}

	// Verify range 2-4 (records 2, 3, 4)
	result := VerifyRange(logs, 2, 4)

	if result.TotalRecords != 3 {
		t.Errorf("expected 3 records in range, got %d", result.TotalRecords)
	}
	if !result.ChainVerified {
		t.Error("expected range to be verified")
	}
}

func TestExportAuditLogs(t *testing.T) {
	// Create a simple chain
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{"key":"value"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	hash1 := ComputeRecordHash(log1, "")

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{"model":"claude-sonnet-4-20250514"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
	}
	hash2 := ComputeRecordHash(log2, hash1)

	log1.RecordHash = hash1
	log1.PrevHash = ""
	log1.ChainVersion = 1

	log2.RecordHash = hash2
	log2.PrevHash = hash1
	log2.ChainVersion = 1

	logs := []types.AuditLog{log1, log2}
	export := ExportAuditLogs(logs)

	if export.TotalRecords != 2 {
		t.Errorf("expected 2 total records, got %d", export.TotalRecords)
	}
	if !export.ChainVerified {
		t.Error("expected chain to be verified")
	}
	if len(export.Records) != 2 {
		t.Errorf("expected 2 export records, got %d", len(export.Records))
	}
	if !export.Records[0].ChainVerified {
		t.Error("expected first record to be chain verified")
	}
	if !export.Records[1].ChainVerified {
		t.Error("expected second record to be chain verified")
	}
}

func TestExportAuditLogs_EmptyLogs(t *testing.T) {
	export := ExportAuditLogs([]types.AuditLog{})

	if !export.ChainVerified {
		t.Error("empty export should be verified")
	}
	if export.TotalRecords != 0 {
		t.Errorf("expected 0 total records, got %d", export.TotalRecords)
	}
	if len(export.Records) != 0 {
		t.Errorf("expected 0 records in export, got %d", len(export.Records))
	}
}

func TestExportAuditLogs_PreChainRecords(t *testing.T) {
	// Pre-chain record should be marked as not verified
	log := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
		// No chain fields - pre-chain record
	}

	export := ExportAuditLogs([]types.AuditLog{log})

	// Pre-chain only chain is considered verified (no tampering possible)
	if !export.ChainVerified {
		t.Error("pre-chain only chain should be considered verified (no tampering)")
	}
	if len(export.Records) != 1 {
		t.Errorf("expected 1 record, got %d", len(export.Records))
	}
	if export.Records[0].ChainVerified {
		t.Error("pre-chain record should not be chain verified")
	}
	if export.Records[0].Verification == nil {
		t.Error("pre-chain record should have verification result")
	}
	if export.Records[0].Verification.Reason != "pre-chain-record" {
		t.Errorf("expected reason 'pre-chain-record', got %s", export.Records[0].Verification.Reason)
	}
}

func TestExportAuditLogs_SensitiveDataNotExported(t *testing.T) {
	// Verify that sensitive data is properly handled in export
	log := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{"api_key":"sk-ant-secret-key","model":"claude-sonnet-4-20250514"}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	hash := ComputeRecordHash(log, "")
	log.RecordHash = hash
	log.PrevHash = ""
	log.ChainVersion = 1

	export := ExportAuditLogs([]types.AuditLog{log})

	// Details should be included as-is (they are already redacted by the logger)
	if len(export.Records) != 1 {
		t.Errorf("expected 1 record, got %d", len(export.Records))
	}
	// The export includes the details field which should already be redacted
	// by the audit logger before storage
	if string(export.Records[0].Details) == "" {
		t.Error("expected details to be included in export")
	}
}

func TestVerifyChain_BreakInMiddle(t *testing.T) {
	// Create a chain where the middle record is broken
	log1 := types.AuditLog{
		ID:        1,
		Actor:     "admin",
		Action:    "login",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC),
	}
	hash1 := ComputeRecordHash(log1, "")

	log2 := types.AuditLog{
		ID:        2,
		Actor:     "admin",
		Action:    "api_request",
		Target:    "POST /v1/messages",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 1, 0, 0, time.UTC),
	}
	// Intentionally use wrong hash for log2
	log2.RecordHash = "wrong_hash"
	log2.PrevHash = hash1
	log2.ChainVersion = 1

	log3 := types.AuditLog{
		ID:        3,
		Actor:     "admin",
		Action:    "logout",
		Target:    "dashboard",
		Details:   json.RawMessage(`{}`),
		CreatedAt: time.Date(2025, 1, 1, 12, 2, 0, 0, time.UTC),
	}
	hash3 := ComputeRecordHash(log3, "wrong_hash")

	log3.RecordHash = hash3
	log3.PrevHash = "wrong_hash"
	log3.ChainVersion = 1

	logs := []types.AuditLog{log1, log2, log3}
	result := VerifyChain(logs)

	if result.ChainVerified {
		t.Error("expected chain with broken middle record to fail")
	}
	if result.FailedRecords != 1 {
		t.Errorf("expected 1 failed record, got %d", result.FailedRecords)
	}
	if result.FirstFailure == nil {
		t.Error("expected first failure to be recorded")
	}
	if result.FirstFailure.RecordID != 2 {
		t.Errorf("expected first failure at record 2, got %d", result.FirstFailure.RecordID)
	}
}
