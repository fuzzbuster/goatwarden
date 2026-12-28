# Run an encrypted local Secret Provider

Use `provider.type: local` to store passwords, access keys, ordinary secrets, and TOTP authenticator keys without Infisical or Bitwarden. The Broker still controls Agent access through Policy Rules, approvals, Grants, and Audit Events.

The [Admin API reference](local-provider-api.md) lists request fields, response fields, limits, and audit failure semantics.

## Start the Broker

For a fresh installation, create the credentials on the deployment host. Keep the original local encryption key for later restarts and restores.

```sh
umask 077
openssl rand -hex 32 > local-provider.key
openssl rand -hex 32 > approver-token
openssl rand -hex 32 > session-secret
```

### Run the Broker in a container

The standalone Compose file starts one Broker and mounts a persistent volume for the approval database and the separate encrypted secret database. The example configuration reads its encryption key from the environment.

```sh
cp deploy/goatwarden.local.docker.example.yaml deploy/goatwarden.local.docker.yaml
export GOATWARDEN_LOCAL_KEY="$(cat local-provider.key)"
export GOATWARDEN_APPROVER_TOKEN="$(cat approver-token)"
export GOATWARDEN_SESSION_SECRET="$(cat session-secret)"
docker compose -f docker-compose.local.yml up -d --build
```

Open `http://127.0.0.1:8080` on the deployment host and sign in as `admin` with the token from `approver-token`. The **Secrets** page manages local entries. The **Audit Events** page shows management and access events. The example defines the `dev` and `prod` Namespaces. Add other Namespaces under `provider.namespaces` and restart the Broker before using them.

The container binds to localhost by default. For use from another machine, configure HTTPS ingress, the Broker's external URL and `web.cookie_secure: true`. Keep `local-provider.key` separate from the secret database and its backups. Recovering encrypted entries requires the original key.

Use the matching CLI release on the machine where the coding agent runs. You can also build the CLI from this checkout.

```sh
CGO_ENABLED=0 go build -o goatwarden ./cmd/goatwarden
```

### Run a development Broker on the host

Prepare a host configuration for local binary testing.

```sh
mkdir -p data
cp deploy/goatwarden.local.example.yaml goatwarden.local.yaml
```

In the copied configuration, replace the two `env:` references with `file:./approver-token` and `file:./session-secret`. The local key is already referenced through `file:./local-provider.key`. Start the host binary with the same three credential files.

```sh
./goatwarden server --config goatwarden.local.yaml
```

## Manage a single entry

Set the CLI connection environment without placing secret values in command arguments.

```sh
export GOATWARDEN_URL=http://127.0.0.1:8080
export GOATWARDEN_APPROVER_TOKEN="$(cat approver-token)"
./goatwarden admin secrets list
```

Create an entry from an existing secret input file, then inspect its metadata.

```sh
./goatwarden admin secrets set dev/APP_PASSWORD --file ./password-input --expected-version 0
./goatwarden admin secrets show dev/APP_PASSWORD
```

`set` reads stdin when no input file is provided. Its required `--expected-version` is 0 for a new entry. Updating or deleting an existing entry uses its current version. A concurrent update produces a conflict instead of overwriting the newer version.

Each `<namespace>/<KEY>` stores one `secret` or `totp` value. Store AK and SK as separate entries, then request both through the existing Agent workflow. The default list and metadata commands omit values. `reveal` is an explicit audited request for the current value; for TOTP it returns a code rather than the authenticator key.

## Import changed entries

JSON imports specify entry kinds. A JSON file has this structure.

```json
{
  "entries": [
    {"secret_ref": "dev/APP_PASSWORD", "kind": "secret", "value": "example-password"},
    {"secret_ref": "dev/APP_TOTP", "kind": "totp", "value": "otpauth://totp/App?secret=JBSWY3DPEHPK3PXP"}
  ]
}
```

An `.env` file supplies ordinary secrets to one selected Namespace.

```dotenv
APP_ACCESS_KEY=example-access-key
APP_SECRET_KEY=example-secret-key
```

Preview an import before applying it.

```sh
./goatwarden admin secrets import --file ./secrets.json --format json --dry-run
./goatwarden admin secrets import --file ./secrets.json --format json
./goatwarden admin secrets import --file ./.env --format env --namespace dev
```

Applying adds missing entries and updates changed entries; identical entries retain their versions. Entries omitted from the file remain stored. An invalid or conflicting batch does not partially update the database. JSON entries can include `expected_version` to reject updates against a different current version.

Treat your import files as secret inputs. Goatwarden does not generate plaintext temporary files, but cannot remove source files you supplied. Import results and Audit Events contain references and operation results, not imported values.

## Use entries as an Agent

Create an Agent with `goatwarden admin agents create`, then use the existing `goatwarden list`, `goatwarden run`, or MCP tools. Agent access still follows the configured Policy Rules. The local example requires human approval for both Namespaces.

```sh
./goatwarden run -s dev/APP_PASSWORD -r "Run application" -- ./application
```

The local provider uses the Broker clock to generate the current TOTP code at redemption. Keep that clock synchronized. Agents receive the code for immediate use. An Approver who explicitly reveals a local TOTP entry also receives its expiry in `valid_until`. The shared parser accepts Base32 keys and RFC 6238 `otpauth://totp` URIs with SHA-1, SHA-256, or SHA-512, 6–8 digits, and a positive period. The local provider rejects a new or updated TOTP entry if the current period ends outside the RFC 3339 date range.

## Inspect storage and audit

The approval database contains metadata and Audit Events. The separate local database and its WAL contain encrypted payloads. The provider decrypts only entries needed by the current operation and keeps no plaintext entry cache.

Management events include metadata queries, creation, update, deletion, reveal/copy purposes, TOTP generation, import preview/application, per-entry outcomes, and failures. Recoverable local audit records merge into the existing hash chain after interruption. Query them through **Audit Events**, `goatwarden admin audit list`, or `/v1/audit`, and verify the chain through `/v1/audit/verify`.

```sh
./goatwarden admin audit list --json
```

The Broker keeps the encryption key available during its runtime. Go strings and HTTP/browser/child-process copies cannot be guaranteed to disappear immediately after an operation. See [ADR-0007](adr/0007-encrypted-local-secret-provider.md) for the storage and memory boundary.
