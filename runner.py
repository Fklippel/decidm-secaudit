#!/usr/bin/env python3
"""Run the controls in controls/*.yml against one target from targets.yml."""
import subprocess
import argparse
import http.client
import json
import re
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parent


def fetch(url, verify_tls):
    """GET a URL without following redirects. Returns (status, headers)."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.netloc, timeout=15, context=context)
    else:
        conn = http.client.HTTPConnection(parts.netloc, timeout=15)
    try:
        conn.request("GET", parts.path or "/")
        response = conn.getresponse()
        return response.status, response.headers
    finally:
        conn.close()


def check_https_redirect(audit, target):
    status, headers = fetch(target["http_url"] + audit["path"], target["verify_tls"])
    location = headers.get("Location", "")
    ok = 300 <= status < 400 and location.startswith("https://")
    return ("pass" if ok else "fail"), f"HTTP {status}, Location: {location or 'none'}"


def check_cookie_flags(audit, target):
    status, headers = fetch(target["base_url"] + audit["path"], target["verify_tls"])
    cookies = headers.get_all("Set-Cookie") or []
    if not cookies:
        return "manual", f"HTTP {status} set no cookie, check by hand"
    missing = []
    for cookie in cookies:
        name = cookie.split("=", 1)[0]
        present = {a.split("=")[0].strip().lower() for a in cookie.split(";")[1:]}
        missing += [f"{name} lacks {f}" for f in audit["flags"] if f.lower() not in present]
    if missing:
        return "fail", "; ".join(missing)
    return "pass", f"{len(cookies)} cookie(s) have {', '.join(audit['flags'])}"


def check_hsts(audit, target):
    url = target["base_url"] + audit["path"]
    status, headers = fetch(url, target["verify_tls"])
    value = headers.get("Strict-Transport-Security", "")
    if not url.startswith("https://"):
        return "fail", "site is not served over HTTPS, so HSTS has no effect"
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    ok = bool(match) and int(match.group(1)) >= audit["min_age"]
    return ("pass" if ok else "fail"), f"Strict-Transport-Security: {value or 'none'}"

def check_http_status(audit, target):
    status, _ = fetch(target["base_url"] + audit["path"], target["verify_tls"])
    if "not_in" in audit:
        forbidden = audit["not_in"]
        ok = status not in forbidden
        return ("pass" if ok else "fail"), f"HTTP {status} (expected not in {forbidden})"
    expected = audit.get("expected_status", [])
    ok = status in expected
    return ("pass" if ok else "fail"), f"HTTP {status} (expected {expected})"

def check_http_header(audit, target):
    status, headers = fetch(target["base_url"] + audit["path"], target["verify_tls"])
    header_name = audit["header"]
    values = headers.get_all(header_name) or []
    joined = " | ".join(values)

    if audit.get("must_be_absent"):
        ok = len(values) == 0
        return ("pass" if ok else "fail"), f"HTTP {status}, {header_name}: {joined or 'absent'}"

    contains = audit.get("contains", "")
    ok = bool(values) and (contains.lower() in joined.lower())
    return ("pass" if ok else "fail"), f"HTTP {status}, {header_name}: {joined or 'none'}"

def check_rails_eval(audit, target):
    container = target.get("container")
    if not container:
        return "error", "missing 'container' in target config"
    cmd = [
        "docker",
        "exec",
        container,
        "bundle",
        "exec",
        "rails",
        "runner",
        audit["code"],
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    out = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
    if proc.returncode != 0:
        err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "rails runner failed"
        return "fail", f"exit {proc.returncode}: {err}"
    ok = out.lower() == "true"
    return ("pass" if ok else "fail"), f"output: {out or 'empty'}"

def check_cmd(audit, target):
    args = [arg.replace("{container}", target.get("container", "")) for arg in audit["command"]]
    cwd = ROOT / audit["cwd"] if "cwd" in audit else ROOT
    proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=120)
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    last_line = combined.splitlines()[-1] if combined else "no output"
    ok = proc.returncode == audit.get("expected_exit", 0)
    return ("pass" if ok else "fail"), f"exit {proc.returncode}: {last_line}"

CHECKS = {
    "https_redirect": check_https_redirect,
    "cookie_flags": check_cookie_flags,
    "hsts": check_hsts,
    "http_status": check_http_status,
    "http_header": check_http_header,
    "rails_eval": check_rails_eval,
    "cmd_check": check_cmd,
}

def run_control(control, target):
    audit = control["audit"]
    if audit["type"] == "manual":
        return "manual", audit.get("instructions", "")
    try:
        return CHECKS[audit["type"]](audit, target)
    except KeyError as error:
        return "error", f"unknown check type or missing field: {error}"
    except (OSError, http.client.HTTPException) as error:
        return "error", f"could not connect: {error}"


def main():
    targets = yaml.safe_load((ROOT / "targets.yml").read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=targets)
    name = parser.parse_args().target

    files = sorted((ROOT / "controls").glob("*.yml"))
    if not files:
        sys.exit("No controls found in controls/")

    started = time.monotonic()
    results = []
    for file in files:
        control = yaml.safe_load(file.read_text())
        status, evidence = run_control(control, targets[name])
        results.append({**control, "status": status, "evidence": evidence})
        print(f"{status.upper():7} {control['id']}  {control['title']}\n        {evidence}")

    summary = {s: sum(r["status"] == s for r in results) for s in ("pass", "fail", "manual", "error")}
    report = {
        "target": name,
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_seconds": round(time.monotonic() - started, 2),
        "summary": summary,
        "results": results,
    }
    out = ROOT / "reports" / f"{name}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    print(f"\n{summary}  ->  {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
