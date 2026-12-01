# Process-memory env injection with output scrubbing for MVP

Status: accepted

The Goatwarden CLI injects redeemed secrets directly into a child process's environment in memory, discards them when the process exits, and scrubs known secret values from stdout/stderr before returning output to the caller. Every Access Request must declare the exact command to be executed so an Approver can reject exfiltration commands (such as `env` or `echo $KEY`).

## Considered Options

- **Local Egress HTTP Proxy with placeholder substitution**: stronger isolation for HTTP APIs because real secrets never enter process memory, but only works for HTTP/HTTPS traffic and breaks non-HTTP CLI tools (`psql`, `ssh`, cloud CLIs, local SDK scripts). Deferred as a future layer.
- **Env injection + command-bound approval + output scrubbing** (chosen): works with any CLI tool or script, leaves nothing on disk, and pairs human command review with accidental-leak redaction.
