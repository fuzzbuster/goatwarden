#!/usr/bin/env python3
"""Drive the local provider's HTMX management with agent-browser."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import urllib.parse
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connection", required=True, help="Private connection.json from local_provider_e2e.py --keep")
    args = parser.parse_args()
    connection_path = Path(args.connection).resolve()
    directory = connection_path.parent
    connection = json.loads(connection_path.read_text())
    binary_receipt = json.loads((directory / "acceptance.json").read_text())
    source_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    url = connection["url"]
    session = "goatwarden-local-" + secrets.token_hex(5)
    checks = []

    def browser(*arguments):
        result = subprocess.run(["agent-browser", "--session", session, "--json", *arguments],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
        with open(directory / "browser.log", "a") as log:
            log.write(result.stdout + result.stderr)
        if result.returncode:
            raise AssertionError("Browser command failed: " + " ".join(arguments[:2]) + "; inspect private browser.log")
        output = json.loads(result.stdout)
        if not output.get("success", True):
            raise AssertionError("Browser command was rejected; inspect private browser.log")
        return output.get("data", output)

    def snapshot():
        return browser("snapshot", "-i")

    def check(expression, name):
        result = browser("eval", expression)
        if isinstance(result, dict):
            result = result.get("result", result)
        if result is not True:
            raise AssertionError(name)
        checks.append(name)

    def open_page(path):
        browser("open", url + path)
        snapshot()

    def click_named(role, name):
        references = snapshot().get("refs", {})
        matches = [reference for reference, item in references.items() if item.get("role") == role and item.get("name") == name]
        if len(matches) != 1:
            raise AssertionError("Expected one " + role + " named " + name)
        browser("scrollintoview", "@" + matches[0])
        browser("click", "@" + matches[0])

    def click_button(name):
        click_named("button", name)

    def api_item(ref, expected=200):
        request = urllib.request.Request(url + "/v1/admin/secrets/item?" + urllib.parse.urlencode({"ref": ref}),
                                         headers={"Authorization": "Bearer " + connection["token"]})
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status != expected:
                raise AssertionError("unexpected metadata status")
            return json.loads(response.read())

    value = "browser-input-" + secrets.token_hex(16)
    replacement = "browser-replacement-" + secrets.token_hex(16)
    suffix = secrets.token_hex(3).upper()
    key = "BROWSER_PASSWORD_" + suffix
    ref = "dev/" + key
    imported_key = "BROWSER_IMPORTED_" + suffix
    totp_key = "BROWSER_TOTP_" + suffix
    try:
        browser("set", "viewport", "1280", "900")
        open_page("/login")
        browser("fill", "#token", connection["token"])
        click_button("Sign In")
        browser("wait", "--fn", "location.pathname === '/approvals'")
        snapshot()
        check("Array.from(document.querySelectorAll('nav a')).some(a => a.textContent === 'Secrets')", "Secrets navigation available to local-provider Approver")
        click_named("link", "Secrets")
        browser("wait", "--fn", "location.pathname === '/secrets'")
        snapshot()
        click_named("link", "New Secret")
        browser("wait", "--fn", "location.pathname === '/secrets/new'")
        snapshot()
        browser("select", "#new-secret-namespace", "dev")
        browser("fill", "#new-secret-key", key)
        browser("fill", "#secret-value", value)
        click_button("Create Secret")
        browser("wait", "--fn", "location.pathname === '/secrets/edit'")
        snapshot()
        check("document.querySelector('#secret-value').value === ''", "edit form never preloads stored secret")
        check("!document.body.textContent.includes(" + json.dumps(value) + ")", "metadata page hides stored secret")
        click_button("Show Secret")
        browser("wait", ".secret-plaintext")
        snapshot()
        check("document.querySelector('.secret-plaintext').textContent === " + json.dumps(value), "Show Secret reveals requested value")
        click_button("Copy Secret")
        browser("wait", "--fn", "document.querySelector('#secret-reveal-result').textContent.includes('clipboard') || document.querySelector('#secret-reveal-result').textContent.includes('Clipboard')")
        snapshot()
        check("document.querySelector('#secret-reveal-result').textContent.includes('Copied') || document.querySelector('#secret-reveal-result').textContent.includes('Select and copy')", "Copy Secret reports clipboard result or fallback")
        check("document.querySelector('.secret-reveal-status').textContent.includes('Hidden in')", "revealed value has a removal countdown")
        browser("fill", "#secret-value", replacement)
        click_button("Save Replacement")
        browser("wait", "--fn", "document.querySelector('#secret-value').value === ''")
        snapshot()
        check("document.querySelector('#secret-value').value === ''", "successful replacement clears input through reload")
        version = api_item(ref)["version"]
        browser("fill", "#secret-value", value)
        browser("eval", "document.querySelector('input[name=expected_version]').value = " + json.dumps(str(version - 1)))
        click_button("Save Replacement")
        browser("wait", "--fn", "!!document.querySelector('#secret-feedback .alert-error')")
        snapshot()
        check("document.querySelector('#secret-feedback').textContent.toLowerCase().includes('version') || document.querySelector('#secret-feedback').textContent.toLowerCase().includes('changed')", "stale update displays recoverable conflict")
        check("document.querySelector('#secret-value').value === " + json.dumps(value), "conflict preserves submitted input")
        open_page("/secrets")
        browser("fill", "#secret-query", key)
        click_button("Search")
        browser("wait", "--fn", "new URLSearchParams(location.search).get('q') === " + json.dumps(key))
        snapshot()
        check("document.querySelector('#secret-results').textContent.includes(" + json.dumps(key) + ")", "HTMX search finds requested reference")

        import_file = directory / ("browser-import-" + suffix + ".json")
        import_file.write_text(json.dumps({"entries": [
            {"secret_ref": "dev/" + imported_key, "kind": "secret", "value": value},
            {"secret_ref": "dev/" + totp_key, "kind": "totp", "value": "otpauth://totp/Browser?secret=JBSWY3DPEHPK3PXP&period=60"},
        ]}))
        import_file.chmod(0o600)
        open_page("/secrets/import")
        browser("upload", "#secret-import-file", str(import_file))
        click_button("Preview Import")
        browser("wait", "--fn", "document.querySelector('#secret-import-result').textContent.includes(" + json.dumps(imported_key) + ")")
        snapshot()
        check("document.querySelector('#secret-import-result').textContent.includes(" + json.dumps(totp_key) + ")", "import preview shows per-entry results")
        check("!document.querySelector('#secret-import-result').textContent.includes(" + json.dumps(value) + ")", "import preview omits input values")
        click_button("Apply Import")
        browser("wait", "--fn", "document.querySelector('#secret-import-result').textContent.toLowerCase().includes('applied')")
        snapshot()
        check("document.querySelector('#secret-import-result').textContent.includes(" + json.dumps(imported_key) + ")", "import application shows per-entry results")
        open_page("/secrets/edit?ref=" + urllib.parse.quote("dev/" + totp_key, safe=""))
        click_button("Generate TOTP Code")
        browser("wait", ".secret-plaintext")
        snapshot()
        check("/^\\d{6}$/.test(document.querySelector('.secret-plaintext').textContent)", "TOTP button displays current code")
        check("!document.body.textContent.includes('JBSWY3DPEHPK3PXP')", "TOTP seed never appears in returned page")
        click_button("Copy TOTP Code")
        browser("wait", "--fn", "document.querySelector('#secret-reveal-result').textContent.includes('clipboard') || document.querySelector('#secret-reveal-result').textContent.includes('Clipboard')")
        snapshot()
        check("/^\\d{6}$/.test(document.querySelector('.secret-plaintext').textContent)", "Copy TOTP requests a code without exposing the seed")
        check("document.querySelector('#secret-reveal-result').textContent.includes('Copied') || document.querySelector('#secret-reveal-result').textContent.includes('Select and copy')", "Copy TOTP reports clipboard result or fallback")
        open_page("/secrets/delete?ref=" + urllib.parse.quote(ref, safe=""))
        browser("check", "input[name=confirm]")
        click_button("Delete Secret")
        browser("wait", "--fn", "location.pathname === '/secrets'")
        snapshot()
        check("!document.querySelector('#secret-results').textContent.includes(" + json.dumps(key) + ")", "confirmed deletion removes entry from list")
        open_page("/audit")
        browser("select", "#filter-event-type", "secret.created")
        click_button("Filter")
        browser("wait", "--fn", "document.body.textContent.includes('secret.created')")
        snapshot()
        check("document.body.textContent.includes(" + json.dumps(key) + ")", "existing audit page filters new management actions")
        open_page("/secrets")
        browser("screenshot", str(directory / "secrets-desktop.png"), "--full")
        for width in (320, 360, 390, 430, 640):
            browser("set", "viewport", str(width), "844")
            check("document.documentElement.scrollWidth <= window.innerWidth",
                  f"credentials list has no horizontal overflow at {width}px")
            check("""(() => {
                const rows = Array.from(document.querySelectorAll('#secret-results tbody tr'));
                const visible = action => {
                    if (!action) return false;
                    const rect = action.getBoundingClientRect();
                    return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth;
                };
                return rows.length > 0 && rows.every(row =>
                    visible(row.querySelector('a[href^="/secrets/edit?"]')) &&
                    visible(row.querySelector('a[href^="/secrets/delete?"]')));
            })()""", f"Edit and Delete controls are visible at {width}px")
        browser("set", "viewport", "390", "844")
        snapshot()
        browser("screenshot", str(directory / "secrets-mobile.png"), "--full")
        mobile_edit = "#secret-results tbody tr:first-child a[href^='/secrets/edit']"
        browser("scrollintoview", mobile_edit)
        browser("click", mobile_edit)
        browser("wait", "--fn", "location.pathname === '/secrets/edit'")
        snapshot()
        check("document.querySelector('#secret-value').value === ''", "mobile Edit opens metadata without revealing the stored value")
        check("document.documentElement.scrollWidth <= innerWidth", "mobile edit form stays within viewport")
        browser("screenshot", str(directory / "secrets-mobile-edit.png"), "--full")
        errors = browser("errors")
        (directory / "browser-errors.json").write_text(json.dumps(errors, indent=2))
        if isinstance(errors, dict) and errors.get("errors"):
            raise AssertionError("browser reports JavaScript errors")
        receipt = {"status": "passed", "checks": checks, "session": session,
                   "source_sha": source_sha, "broker_source_sha": binary_receipt["source_sha"],
                   "binary_sha256": binary_receipt["binary_sha256"]}
        (directory / "browser-acceptance.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps({"status": "passed", "checks": len(checks), "artifacts": str(directory)}))
    except Exception as error:
        (directory / ("browser-failure-" + session + ".json")).write_text(json.dumps({
            "status": "failed", "error_type": type(error).__name__,
            "stage": str(error) if isinstance(error, AssertionError) else "unexpected browser exception",
            "passed_checks": checks,
            "source_sha": source_sha, "broker_source_sha": binary_receipt["source_sha"],
        }, indent=2) + "\n")
        raise
    finally:
        subprocess.run(["agent-browser", "--session", session, "close"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)


if __name__ == "__main__":
    main()
