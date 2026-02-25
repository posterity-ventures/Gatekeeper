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
		hasWrite         bool
		hasDelete        bool
		hasFetch         bool
		writePaths       []string
		deletePaths      []string
		fetchDomains     []string
		fetchMethods     []string
		fetchMaxResponse int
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
		case "net.fetch":
			hasFetch = true
			fetchDomains = appendUnique(fetchDomains, token.Scope.Domains...)
			fetchMethods = appendUnique(fetchMethods, token.Scope.Methods...)
			if token.Scope.MaxResponseBytes > 0 {
				if fetchMaxResponse == 0 || token.Scope.MaxResponseBytes < fetchMaxResponse {
					fetchMaxResponse = token.Scope.MaxResponseBytes
				}
			}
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
	if hasFetch {
		tool := ToolDef{
			Name:        "net.fetch",
			Description: "Fetch URL over HTTP",
			Risk:        "DISRUPTIVE",
			Domains:     fetchDomains,
			Methods:     fetchMethods,
		}
		if fetchMaxResponse > 0 {
			tool.MaxResponseBytes = fetchMaxResponse
		}
		tools = append(tools, tool)
	}

	// Git tools are always visible (policy decides ALLOW/ASK/DENY)
	tools = append(tools,
		ToolDef{
			Name:        "git.commit",
			Description: "Create a git commit",
			Risk:        "DISRUPTIVE",
		},
		ToolDef{
			Name:        "git.push",
			Description: "Push commits to remote",
			Risk:        "DISRUPTIVE",
		},
		ToolDef{
			Name:        "git.pr",
			Description: "Create a pull request",
			Risk:        "DISRUPTIVE",
		},
	)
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
