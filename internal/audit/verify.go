package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/example/local-ai-gateway/internal/types"
)

type VerificationResult struct {
	RecordID        int64  `json:"record_id"`
	HashMatches     bool   `json:"hash_matches"`
	PrevHashMatches bool   `json:"prev_hash_matches"`
	RecordIndex     int    `json:"record_index"`
	Reason          string `json:"reason,omitempty"`
}

type ChainVerificationResult struct {
	ChainVerified       bool                  `json:"chain_verified"`
	TotalRecords        int                   `json:"total_records"`
	VerifiedRecords     int                   `json:"verified_records"`
	PreChainRecords     int                   `json:"pre_chain_records"`
	FailedRecords       int                   `json:"failed_records"`
	VerificationDetails []VerificationResult  `json:"verification_details"`
	FirstFailure        *VerificationResult  `json:"first_failure,omitempty"`
}

type ExportRecord struct {
	ID             int64                `json:"id"`
	Actor          string               `json:"actor"`
	Action         string               `json:"action"`
	Target         string               `json:"target"`
	Details        json.RawMessage      `json:"details"`
	CreatedAt      time.Time            `json:"created_at"`
	ChainVerified  bool                 `json:"chain_verified"`
	Verification   *VerificationResult  `json:"verification,omitempty"`
}

type AuditExport struct {
	ExportedAt    time.Time      `json:"exported_at"`
	StartTime     time.Time      `json:"start_time"`
	EndTime       time.Time      `json:"end_time"`
	TotalRecords  int            `json:"total_records"`
	ChainVerified bool           `json:"chain_verified"`
	Records       []ExportRecord `json:"records"`
}

func ComputeRecordHash(log types.AuditLog, prevHash string) string {
	canonical := buildCanonicalRecord(log)
	data := prevHash + canonical
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

func buildCanonicalRecord(log types.AuditLog) string {
	var detailsStr string
	if len(log.Details) > 0 {
		detailsStr = canonicalizeDetails(log.Details)
	}

	createdAt := ""
	if !log.CreatedAt.IsZero() {
		createdAt = log.CreatedAt.Format(time.RFC3339Nano)
	}

	return fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		log.ID,
		log.Actor,
		log.Action,
		log.Target,
		detailsStr,
		createdAt,
	)
}

func canonicalizeDetails(details json.RawMessage) string {
	var raw map[string]interface{}
	if err := json.Unmarshal(details, &raw); err != nil {
		return string(details)
	}

	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		v := raw[k]
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}

	return strings.Join(parts, ",")
}

func VerifySingle(log types.AuditLog, prevHash string) bool {
	computedHash := ComputeRecordHash(log, prevHash)
	return computedHash == log.RecordHash
}

func VerifyChain(logs []types.AuditLog) *ChainVerificationResult {
	result := &ChainVerificationResult{
		TotalRecords:        len(logs),
		VerificationDetails: make([]VerificationResult, 0, len(logs)),
	}

	if len(logs) == 0 {
		result.ChainVerified = true
		return result
	}

	var prevHash string
	for i, log := range logs {
		vr := VerificationResult{
			RecordID:    log.ID,
			RecordIndex: i,
		}

		if log.ChainVersion == 0 && log.RecordHash == "" {
			vr.HashMatches = false
			vr.PrevHashMatches = false
			vr.Reason = "pre-chain-record"
			result.PreChainRecords++
			result.VerificationDetails = append(result.VerificationDetails, vr)
			prevHash = ""
			continue
		}

		computedHash := ComputeRecordHash(log, prevHash)
		vr.HashMatches = (computedHash == log.RecordHash)

		if log.PrevHash != "" && prevHash != "" {
			vr.PrevHashMatches = (log.PrevHash == prevHash)
		} else {
			vr.PrevHashMatches = true
		}

		isVerified := vr.HashMatches && vr.PrevHashMatches
		if isVerified {
			result.VerifiedRecords++
		} else {
			result.FailedRecords++
			if result.FirstFailure == nil {
				result.VerificationDetails = append(result.VerificationDetails, vr)
				result.FirstFailure = &result.VerificationDetails[len(result.VerificationDetails)-1]
			} else {
				result.VerificationDetails = append(result.VerificationDetails, vr)
			}
		}

		result.VerificationDetails = append(result.VerificationDetails, vr)

		if log.RecordHash != "" {
			prevHash = log.RecordHash
		}
	}

	result.ChainVerified = (result.FailedRecords == 0) || (result.VerifiedRecords == 0 && result.PreChainRecords > 0)

	return result
}

func VerifyRange(logs []types.AuditLog, startID, endID int64) *ChainVerificationResult {
	var filtered []types.AuditLog
	for _, log := range logs {
		if log.ID >= startID && log.ID <= endID {
			filtered = append(filtered, log)
		}
	}

	if len(filtered) == 0 {
		return &ChainVerificationResult{ChainVerified: true}
	}

	result := &ChainVerificationResult{
		TotalRecords:        len(filtered),
		VerificationDetails: make([]VerificationResult, 0, len(filtered)),
	}

	for i, log := range filtered {
		vr := VerificationResult{
			RecordID:    log.ID,
			RecordIndex: i,
		}

		if log.ChainVersion == 0 && log.RecordHash == "" {
			vr.HashMatches = false
			vr.PrevHashMatches = false
			vr.Reason = "pre-chain-record"
			result.PreChainRecords++
			result.VerificationDetails = append(result.VerificationDetails, vr)
			continue
		}

		computedHash := ComputeRecordHash(log, log.PrevHash)
		vr.HashMatches = (computedHash == log.RecordHash)
		vr.PrevHashMatches = true

		isVerified := vr.HashMatches
		if isVerified {
			result.VerifiedRecords++
		} else {
			result.FailedRecords++
			if result.FirstFailure == nil {
				result.VerificationDetails = append(result.VerificationDetails, vr)
				result.FirstFailure = &result.VerificationDetails[len(result.VerificationDetails)-1]
			} else {
				result.VerificationDetails = append(result.VerificationDetails, vr)
			}
		}

		result.VerificationDetails = append(result.VerificationDetails, vr)
	}

	result.ChainVerified = (result.FailedRecords == 0) || (result.VerifiedRecords == 0 && result.PreChainRecords > 0)

	return result
}

func ExportAuditLogs(logs []types.AuditLog) *AuditExport {
	export := &AuditExport{
		Records: make([]ExportRecord, 0, len(logs)),
	}

	if len(logs) == 0 {
		export.ChainVerified = true
		return export
	}

	var earliest, latest time.Time
	for _, log := range logs {
		if earliest.IsZero() || log.CreatedAt.Before(earliest) {
			earliest = log.CreatedAt
		}
		if latest.IsZero() || log.CreatedAt.After(latest) {
			latest = log.CreatedAt
		}
	}
	export.StartTime = earliest
	export.EndTime = latest
	export.ExportedAt = time.Now().UTC()
	export.TotalRecords = len(logs)

	chainResult := VerifyChain(logs)
	export.ChainVerified = chainResult.ChainVerified

	verificationMap := make(map[int64]*VerificationResult)
	for i, vr := range chainResult.VerificationDetails {
		if vr.RecordID != 0 {
			for _, log := range logs {
				if log.ID == vr.RecordID {
					verificationMap[log.ID] = &chainResult.VerificationDetails[i]
					break
				}
			}
		}
	}

	for _, log := range logs {
		rec := ExportRecord{
			ID:        log.ID,
			Actor:     log.Actor,
			Action:    log.Action,
			Target:    log.Target,
			Details:   log.Details,
			CreatedAt: log.CreatedAt,
		}

		if log.ChainVersion == 0 && log.RecordHash == "" {
			rec.ChainVerified = false
			rec.Verification = &VerificationResult{
				RecordID: log.ID,
				Reason:   "pre-chain-record",
			}
		} else {
			if vr, ok := verificationMap[log.ID]; ok {
				rec.ChainVerified = vr.HashMatches && vr.PrevHashMatches
				rec.Verification = vr
			} else {
				rec.ChainVerified = false
				rec.Verification = &VerificationResult{
					RecordID: log.ID,
					Reason:   "verification-not-available",
				}
			}
		}

		export.Records = append(export.Records, rec)
	}

	return export
}
