# 09: Streaming CLI output scrubbing (low-priority post-core hardening)

**What to build:** Harden `goatwarden run` against accidental or prompt-injection-driven secret exfiltration through command output by streaming child `stdout` and `stderr` through a real-time secret scrubber that redacts injected secret values before anything reaches the caller or AI agent context.

**Blocked by:** 07: goatwarden CLI (list & run with ephemeral memory env injection)

**Status:** resolved

- [x] `goatwarden run` captures child `stdout` and `stderr` over pipes and streams them through a sliding-window secret scrubber that replaces every redeemed secret's raw value, URL-encoded form, and Base64-encoded form with `[REDACTED]`.
- [x] Secrets split across arbitrary I/O read chunk boundaries are reliably scrubbed without dropping or corrupting surrounding output bytes.
- [x] Only non-empty secret values of length ≥ 6 are registered for scrubbing so short values do not corrupt normal output.
- [x] No `--no-scrub` or bypass flag is exposed on the CLI, preventing an AI agent from disabling output redaction.
- [x] Streaming scrubbing across chunk boundaries, raw/URL-encoded/Base64 variants, minimum-length threshold, and preserved child exit codes are verified end-to-end via the CLI seam using real subprocesses.

## Comments

- Resolved on branch `feat/goatwarden` via merge `d9b9ea7` (with code-review cleanup in `00cde82`).
