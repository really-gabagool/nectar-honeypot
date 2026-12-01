# Changelog

## 1.2.3 (2026-11-27)

First public release.

### Anti-fingerprinting
- Details of the fake host that were the same in every install (service username, internal subnet and IPs, AWS account ID, IAM role, EC2 instance IDs, S3 bucket names, bcrypt hashes, uptime) are now generated once per install and saved in `canary.json`.
- Decoy `/.claude/.credentials.json` now returns the same tokens and `expiresAt` on every fetch instead of new ones each time.
- IMDS credential timestamps are now relative to the current time instead of hardcoded.
- Shipped defaults and `nectar.example.json` now use neutral placeholders.

### Fixes
- A non-object `params` or `arguments`, or a non-string `method` or tool `name`, now gets JSON-RPC `-32602`/`-32600` like the MCP SDK, instead of an HTTP 500.
- A missing required tool argument now returns a FastMCP/pydantic-style validation error, and tool errors no longer expose Python exception names.
- An empty JSON-RPC batch (`[]`) is now rejected with `Invalid Request`.
- Shell pipelines work: `head`, `tail`, `grep`, `wc`, `sort`, `uniq` and friends filter piped text or files, `&&`/`||` short-circuit, and piping into `sh`/`bash` is silent.
- `aws_get_secret` for databases no longer breaks on passwords containing `#`; generated passwords no longer use `#`.
- Timeouts and connection resets from scanners no longer print tracebacks to stderr/journald.
- `canary.json` is created with mode 600 from the start.

### Upgrading
On first start, 1.2.3 adds a `world` section to your existing `canary.json`. Your canary tokens and model digests are kept, but the fake username, IPs and similar details will change once.

### Added
- LICENSE (MIT), `.gitignore`, responsible-use section in the README.
