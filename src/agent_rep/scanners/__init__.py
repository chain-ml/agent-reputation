"""Scanner adapters for self-run security scanners.

Each adapter wraps a third-party scanner CLI, handles Docker sandboxing,
parses output into our unified ScanResult model, and stores results in Postgres.

Ownership: Claude Code (ccode-spike branch)
Cross-review: Codex reviews PRs touching this package.
"""
