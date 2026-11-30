#!/usr/bin/env python3
"""One-time recovery dispatch for the registered Minecraft Hosting runner."""
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import jwt
import requests

TRIGGER = Path(".github/umn-admin-node-bootstrap.trigger")
CONSUMED = Path("database/admin-hosting-bootstrap-consumed.json")
REGISTRY = Path("database/instances.json")
TARGET_REPOSITORY = "Iustin-dev2014/Minecraft-Hosting"
TARGET_INSTANCE = "umn-1473573546"


def persist_marker(record):
    token = str(os.environ.get("GH_TOKEN", "")).strip()
    if not token:
        raise RuntimeError("The workflow GitHub token is unavailable for idempotent recovery recording.")
    branch = os.environ.get("GITHUB_REF_NAME", "main")
    url = "https://api.github.com/repos/Iustin-dev2014/Admin/contents/database/admin-hosting-bootstrap-consumed.json"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    encoded = __import__("base64").b64encode(
        (json.dumps(record, indent=2) + "\n").encode("utf-8")
    ).decode("ascii")
    for attempt in range(1, 9):
        existing = requests.get(url, headers=headers, params={"ref": branch}, timeout=20)
        if existing.status_code == 200:
            sha = str(existing.json().get("sha", ""))
            if not sha:
                raise RuntimeError("GitHub did not return the existing recovery marker SHA.")
        elif existing.status_code == 404:
            sha = ""
        else:
            raise RuntimeError(f"Could not inspect one-time recovery marker (HTTP {existing.status_code}).")
        payload = {
            "message": "UMN: record one-time Hosting recovery dispatch",
            "content": encoded,
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha
        saved = requests.put(url, headers=headers, json=payload, timeout=25)
        if saved.status_code in (200, 201):
            print("[UMN Admin] One-time recovery marker saved through GitHub Contents API.")
            return
        if saved.status_code not in (409, 422):
            raise RuntimeError(f"Could not persist one-time recovery marker (HTTP {saved.status_code}): {saved.text[:300]}")
        print(f"[UMN Admin] Recovery marker changed concurrently; refreshing its SHA (attempt {attempt}/8).")
        time.sleep(min(attempt, 5))
    raise RuntimeError("Could not persist one-time recovery marker after 8 conflict-safe attempts.")


if CONSUMED.exists():
    print("[UMN Admin] One-time Hosting recovery was already consumed; no automatic restart is needed.")
    raise SystemExit(0)
if not TRIGGER.is_file():
    print("[UMN Admin] No one-time Hosting recovery marker is present; skipping.")
    raise SystemExit(0)
if not REGISTRY.is_file():
    raise SystemExit("Admin registry is missing; refusing an automatic Hosting dispatch.")

registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
instance = registry.get("instances", {}).get(TARGET_INSTANCE)
if not isinstance(instance, dict):
    raise SystemExit(f"Registered instance {TARGET_INSTANCE} is missing; refusing an ungrounded dispatch.")
if (instance.get("repository") != TARGET_REPOSITORY
        or str(instance.get("repository_id", "")) != "1473573546"
        or str(instance.get("account_id", "")) != "344413631"):
    raise SystemExit("Registered Hosting repository identity does not match the one-time recovery target.")
if instance.get("revoked") or instance.get("locked") or instance.get("resetted") or instance.get("unregistered"):
    raise SystemExit("The registered Hosting instance is locked, revoked, or reset; automatic recovery is blocked.")

previous_run_id = str(instance.get("run_id", ""))
app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
private_key = private_key.replace("\r\n", "\n").replace("\\r\\n", "\\n").replace("\\n", "\n")
if not app_id.isdigit() or not private_key:
    raise SystemExit("Existing GitHub App credentials are unavailable.")

now = int(time.time())
app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": int(app_id)},
                     private_key, algorithm="RS256")
headers = {
    "Accept": "application/vnd.github+json",
    "Authorization": f"Bearer {app_jwt}",
    "X-GitHub-Api-Version": "2022-11-28",
}
installation = requests.get(
    f"https://api.github.com/repos/{TARGET_REPOSITORY}/installation",
    headers=headers, timeout=20
)
if installation.status_code != 200:
    raise SystemExit(f"GitHub App installation lookup failed (HTTP {installation.status_code}).")
installation_id = int(installation.json().get("id", 0))
if not installation_id:
    raise SystemExit("GitHub App installation ID was not returned.")
token_response = requests.post(
    f"https://api.github.com/app/installations/{installation_id}/access_tokens",
    headers=headers, json={"repositories": ["Minecraft-Hosting"]}, timeout=20
)
if token_response.status_code not in (200, 201):
    raise SystemExit(f"GitHub App installation token creation failed (HTTP {token_response.status_code}).")
token_data = token_response.json()
permissions = token_data.get("permissions", {})
if permissions and permissions.get("actions") not in ("write", "admin"):
    raise SystemExit("GitHub App installation does not have Actions: write permission.")
token = str(token_data.get("token", ""))
if not token:
    raise SystemExit("GitHub App did not return an installation token.")
api_headers = {
    "Accept": "application/vnd.github+json",
    "Authorization": f"Bearer {token}",
    "X-GitHub-Api-Version": "2022-11-28",
}

# A node visible in the Admin tailnet must never be silently replaced just
# because its encrypted state or repository metadata is missing. Confirm that
# any existing Hosting peer is exactly the identity recorded by Hosting.
tailnet = subprocess.run(
    ["tailscale", "status", "--json"], check=True, capture_output=True, text=True, timeout=15
)
tailnet_data = json.loads(tailnet.stdout)
hosting_peers = [
    peer for peer in (tailnet_data.get("Peer") or {}).values()
    if str(peer.get("HostName", "")).split(".")[0] == TARGET_INSTANCE
]
if len(hosting_peers) > 1:
    raise SystemExit("Multiple Minecraft Hosting devices with the expected hostname exist in Tailscale; refusing any new dispatch.")
if hosting_peers:
    peer = hosting_peers[0]
    peer_id = str(peer.get("ID", ""))
    metadata_url = f"https://api.github.com/repos/{TARGET_REPOSITORY}/contents/.github/umn-tailscale-device.json"
    metadata_response = requests.get(
        metadata_url, headers=api_headers, params={"ref": "main"}, timeout=20
    )
    if metadata_response.status_code != 200:
        raise SystemExit(
            "A Minecraft Hosting Tailscale device already exists in the tailnet, "
            "but its public identity record is missing or unreadable. Refusing to create a replacement. "
            "Remove the orphan manually only after confirming its identity."
        )
    try:
        metadata = json.loads(
            __import__("base64").b64decode(
                metadata_response.json().get("content", ""), validate=False
            ).decode("utf-8")
        )
    except Exception as exc:
        raise SystemExit(f"Existing Minecraft Hosting Tailscale metadata is invalid: {exc}")
    if (metadata.get("instance_id") != TARGET_INSTANCE
            or metadata.get("device_id") != peer_id
            or metadata.get("identity") != "persistent-non-ephemeral"):
        raise SystemExit(
            f"Existing Minecraft Hosting Tailscale peer {peer_id or '(unknown ID)'} "
            "does not match the saved repository identity. Refusing to create or dispatch a replacement."
        )
    print(
        f"[UMN Admin] Existing Hosting Tailscale identity confirmed: {peer_id}; "
        f"online={peer.get('Online', False)}. The workflow may only restore this identity."
    )

if previous_run_id.isdigit():
    previous = requests.get(
        f"https://api.github.com/repos/{TARGET_REPOSITORY}/actions/runs/{previous_run_id}",
        headers=api_headers, timeout=20
    )
    if previous.status_code == 200 and str(previous.json().get("status", "")).lower() in {
        "queued", "in_progress", "waiting", "requested", "pending"
    }:
        raise SystemExit(f"Previous Hosting workflow {previous_run_id} is still active; refusing a duplicate dispatch.")
    if previous.status_code not in (200, 404, 410):
        raise SystemExit(f"Could not verify previous Hosting workflow (HTTP {previous.status_code}).")

java_version = str(instance.get("java_version") or "21")
if java_version not in {"8", "17", "21", "25"}:
    java_version = "21"
record = {
    "schema_version": 1,
    "status": "dispatching",
    "instance_id": TARGET_INSTANCE,
    "repository": TARGET_REPOSITORY,
    "dispatch_started_at": datetime.now(timezone.utc).isoformat(),
    "previous_run_id": previous_run_id,
    "session_minutes": 300,
    "java_version": java_version,
    "workflow_url": f"https://github.com/{TARGET_REPOSITORY}/actions",
}
# Write the idempotency marker BEFORE dispatch so an interrupted Admin runner
# cannot accidentally start the same Hosting instance twice.
persist_marker(record)

dispatch = requests.post(
    f"https://api.github.com/repos/{TARGET_REPOSITORY}/actions/workflows/hosting-dispatch.yml/dispatches",
    headers=api_headers,
    json={"ref": "main", "inputs": {"session_minutes": "300", "java_version": java_version}},
    timeout=25,
)
if dispatch.status_code not in (200, 201, 204):
    record["status"] = "dispatch_failed"
    record["failure"] = f"HTTP {dispatch.status_code}: {dispatch.text[:300]}"
    try:
        persist_marker(record)
    except Exception as exc:
        print(f"[UMN Admin] Could not update failed recovery marker: {type(exc).__name__}: {exc}")
    raise SystemExit(f"GitHub Hosting workflow dispatch failed (HTTP {dispatch.status_code}): {dispatch.text[:400]}")

record["status"] = "dispatched"
record["dispatched_at"] = datetime.now(timezone.utc).isoformat()
persist_marker(record)
summary = Path(os.environ.get("GITHUB_STEP_SUMMARY", "/dev/null"))
with summary.open("a", encoding="utf-8") as handle:
    handle.write("## One-time Minecraft Hosting recovery\n\n")
    handle.write(f"- Instance: `{TARGET_INSTANCE}`\n")
    handle.write("- GitHub Actions dispatch: **accepted**\n")
    handle.write(f"- [Open Hosting Actions]({record['workflow_url']})\n")
print(f"[UMN Admin] One-time START dispatched for {TARGET_INSTANCE}; GitHub accepted the workflow request.")
