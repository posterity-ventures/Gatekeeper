package audit

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gatekeeper/api/internal/events"
)

const maxLogBytes = 4096

type Logger struct {
	mu       sync.Mutex
	file     *os.File
	seq      int64
	prevHash string
	chainID  string
}

type logPayload struct {
	Seq      int64           `json:"seq"`
	ChainID  string          `json:"chain_id"`
	PrevHash string          `json:"prev_hash,omitempty"`
	Type     string          `json:"type"`
	Time     time.Time       `json:"time"`
	Data     json.RawMessage `json:"data"`
}

type logEntry struct {
	Seq       int64           `json:"seq"`
	ChainID   string          `json:"chain_id"`
	PrevHash  string          `json:"prev_hash,omitempty"`
	EntryHash string          `json:"entry_hash"`
	Type      string          `json:"type"`
	Time      time.Time       `json:"time"`
	Data      json.RawMessage `json:"data"`
}

func New(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	seq, prevHash, chainID, err := readTailState(path)
	if err != nil {
		return nil, err
	}
	if chainID == "" {
		chainID = randomChainID()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &Logger{file: f, seq: seq, prevHash: prevHash, chainID: chainID}, nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

func (l *Logger) Log(evt events.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()

	data, err := json.Marshal(evt.Data)
	if err != nil {
		return
	}

	payload := logPayload{
		Seq:      l.seq + 1,
		ChainID:  l.chainID,
		PrevHash: l.prevHash,
		Type:     evt.Type,
		Time:     evt.Time.UTC(),
		Data:     data,
	}
	entry := logEntry{
		Seq:      payload.Seq,
		ChainID:  payload.ChainID,
		PrevHash: payload.PrevHash,
		Type:     payload.Type,
		Time:     payload.Time,
		Data:     payload.Data,
	}
	entry.EntryHash = computeEntryHash(payload)

	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = l.file.Write(append(b, '\n'))
	l.seq = payload.Seq
	l.prevHash = entry.EntryHash
}

func computeEntryHash(payload logPayload) string {
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func readTailState(path string) (int64, string, string, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, "", "", nil
		}
		return 0, "", "", err
	}
	defer file.Close()

	var (
		lastSeq   int64
		lastHash  string
		lastChain string
	)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry logEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return 0, "", "", err
		}
		lastSeq = entry.Seq
		lastHash = entry.EntryHash
		lastChain = entry.ChainID
	}
	if err := scanner.Err(); err != nil {
		return 0, "", "", err
	}
	return lastSeq, lastHash, lastChain, nil
}

func randomChainID() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func RedactString(input string) string {
	if strings.Contains(input, "-----BEGIN") {
		return "[REDACTED_PEM]"
	}
	if len(input) > maxLogBytes {
		return input[:maxLogBytes] + "...[truncated]"
	}
	return input
}
