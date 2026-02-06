package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"gatekeeper/api/internal/audit"
	"gatekeeper/api/internal/events"
)

func main() {
	path := flag.String("path", "", "Path to write fixture audit JSONL")
	flag.Parse()
	if *path == "" {
		fmt.Fprintln(os.Stderr, "missing --path")
		os.Exit(2)
	}
	logger, err := audit.New(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	defer logger.Close()
	logger.Log(events.Event{
		Type: "fixture_start",
		Time: time.Now().UTC(),
		Data: map[string]any{"ok": true},
	})
	logger.Log(events.Event{
		Type: "fixture_done",
		Time: time.Now().UTC(),
		Data: map[string]any{"ok": true},
	})
}
