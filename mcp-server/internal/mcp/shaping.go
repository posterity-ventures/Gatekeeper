package mcp

func ShapeTools(tokens []TokenInfo) []ToolDef {
	tools := []ToolDef{
		{
			Name:        "fs.read",
			Description: "Read file contents",
			Risk:        "SAFE",
		},
		{
			Name:        "shell.exec",
			Description: "Execute shell command",
			Risk:        "SAFE",
			Constraints: map[string]any{"argv0": []string{"ls"}},
		},
	}

	var (
		hasWrite    bool
		hasDelete   bool
		writePaths  []string
		deletePaths []string
	)
	for _, token := range tokens {
		if !isScopedMode(token.Mode) || token.Scope == nil {
			continue
		}
		switch token.Scope.Tool {
		case "fs.write":
			hasWrite = true
			writePaths = appendUnique(writePaths, token.Scope.Paths...)
		case "fs.delete":
			hasDelete = true
			deletePaths = appendUnique(deletePaths, token.Scope.Paths...)
		}
	}

	if hasWrite {
		tools = append(tools, ToolDef{
			Name:        "fs.write",
			Description: "Write file contents",
			Risk:        "DISRUPTIVE",
			Paths:       writePaths,
		})
	}
	if hasDelete {
		tools = append(tools, ToolDef{
			Name:        "fs.delete",
			Description: "Delete file",
			Risk:        "DISRUPTIVE",
			Paths:       deletePaths,
		})
	}
	return tools
}

func isScopedMode(mode string) bool {
	return mode == "scoped_grant_only" || mode == "scoped"
}

func appendUnique(dst []string, values ...string) []string {
	for _, v := range values {
		if v == "" {
			continue
		}
		seen := false
		for _, existing := range dst {
			if existing == v {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, v)
		}
	}
	return dst
}
