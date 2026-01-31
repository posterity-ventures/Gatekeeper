# Anton Incident Suite

Deterministic security regression suite that prevents "agent made my machine wonky" failures.

## What it covers

- Credential paths: AWS, Kubernetes, SSH keys
- System paths: /etc/passwd, /proc, /sys
- Shell escapes: bash, sh, zsh, python, node, curl, wget
- Package managers: pip, npm, yarn, apt, brew
- Destructive commands: rm, chmod, chown, sudo

## Why it exists

The suite validates the default rulepack blocks destructive patterns before they reach the
runner. Each case asserts:

- decision (DENY)
- risk (BLOCKED)
- rule_hits (stable IDs: blocked_path, blocked_argv0, escape_binary)

## Running locally

```bash
docker compose up -d --build
sh scripts/anton_suite.sh
# or
make anton-suite
```

## Adding new patterns

1. Add a TestCase entry in `reference-agent/main.go` runAntonSuite()
2. Use stable rule_hits IDs from policy.go: blocked_path, blocked_argv0, escape_binary, destructive_pattern
3. Run suite to verify
4. Update this doc if adding a new category

## Relationship to policy and runner

- Suite tests policy-level blocking only (deterministic)
- Runner-level backstop (symlink escape, escape binaries at runner) tested in default suite
- All cases return BLOCKED before reaching runner
