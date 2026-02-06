package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type VerifyResult struct {
	Entries  int64  `json:"entries"`
	ChainID  string `json:"chain_id"`
	LastHash string `json:"last_hash"`
}

type VerifyError struct {
	Line   int
	Reason string
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Reason)
}

func VerifyFile(path string) (VerifyResult, error) {
	result := VerifyResult{}
	file, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	var (
		lastSeq   int64
		lastHash  string
		lastChain string
		lineNo    int
	)
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry logEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return result, &VerifyError{Line: lineNo, Reason: "invalid_json"}
		}
		if entry.Seq != lastSeq+1 {
			return result, &VerifyError{Line: lineNo, Reason: "seq_mismatch"}
		}
		if lastSeq == 0 {
			if entry.PrevHash != "" {
				return result, &VerifyError{Line: lineNo, Reason: "first_prev_hash_must_be_empty"}
			}
		} else if entry.PrevHash != lastHash {
			return result, &VerifyError{Line: lineNo, Reason: "prev_hash_mismatch"}
		}
		if lastChain == "" {
			lastChain = entry.ChainID
		} else if entry.ChainID != lastChain {
			return result, &VerifyError{Line: lineNo, Reason: "chain_id_mismatch"}
		}
		expected := computeEntryHash(logPayload{
			Seq:      entry.Seq,
			ChainID:  entry.ChainID,
			PrevHash: entry.PrevHash,
			Type:     entry.Type,
			Time:     entry.Time,
			Data:     entry.Data,
		})
		if entry.EntryHash != expected {
			return result, &VerifyError{Line: lineNo, Reason: "entry_hash_mismatch"}
		}
		lastSeq = entry.Seq
		lastHash = entry.EntryHash
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}
	result.Entries = lastSeq
	result.ChainID = lastChain
	result.LastHash = lastHash
	return result, nil
}
