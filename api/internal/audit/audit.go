package audit

import (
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
	mu   sync.Mutex
	file *os.File
}

func New(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &Logger{file: f}, nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

func (l *Logger) Log(evt events.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := struct {
		Type string    `json:"type"`
		Time time.Time `json:"time"`
		Data any       `json:"data"`
	}{
		Type: evt.Type,
		Time: evt.Time,
		Data: evt.Data,
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = l.file.Write(append(b, '\n'))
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
