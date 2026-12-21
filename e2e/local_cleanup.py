#!/usr/bin/env python3
"""Close only the Broker and browser recorded by one local acceptance run."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", required=True)
    args = parser.parse_args()
    directory = Path(args.artifact_dir).resolve()
    receipt = json.loads((directory / "acceptance.json").read_text())
    if receipt.get("status") != "passed" or not re.fullmatch(r"[0-9a-f]{64}", receipt.get("binary_sha256", "")):
        raise SystemExit("Not a completed local acceptance receipt")

    result = {"broker": "already_stopped", "browser": "not_recorded"}
    pid = int((directory / "broker.pid").read_text())
    if pid <= 1:
        raise SystemExit("Invalid test Broker PID")
    process = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    if process.returncode == 0 and process.stdout.strip():
        command = process.stdout.strip()
        _, marker, config = command.partition(" server --config ")
        if not marker or Path(config).resolve() != (directory / "broker.yaml").resolve():
            raise SystemExit("PID no longer belongs to this acceptance Broker; left untouched")
        os.kill(pid, signal.SIGTERM)
        result["broker"] = "termination_requested"

    browser_receipt = directory / "browser-acceptance.json"
    if browser_receipt.exists():
        browser = json.loads(browser_receipt.read_text())
        session = browser.get("session", "")
        if browser.get("status") != "passed" or not re.fullmatch(r"goatwarden-local-[0-9a-f]{10}", session):
            raise SystemExit("Browser receipt is outside the local acceptance scope; left untouched")
        closed = subprocess.run(["agent-browser", "--session", session, "close", "--json"],
                                capture_output=True, text=True, timeout=40)
        if closed.returncode:
            raise SystemExit("Recorded test browser could not be closed")
        result["browser"] = "recorded_session_closed"
    print(json.dumps(result))


if __name__ == "__main__":
    main()
