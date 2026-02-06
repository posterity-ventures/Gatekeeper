package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"gatekeeper/api/internal/audit"
)

func main() {
	path := flag.String("path", "", "Path to audit JSONL file")
	flag.Parse()
	if *path == "" {
		fmt.Fprintln(os.Stderr, "missing --path")
		os.Exit(2)
	}
	result, err := audit.VerifyFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(result)
}
