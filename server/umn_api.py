#!/usr/bin/env python3
import argparse
import base64
import pty
import select
import signal
import copy
import hashlib
import hmac
import html
import secrets
import ipaddress
import logging
import json
import os
import re
import subprocess
import tempfile
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, request, session
from werkzeug.exceptions import HTTPException
import jwt
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "database" / "instances.json"
COMMANDS_PATH = ROOT / "database" / "commands.json"
HOSTS_PATH = ROOT / "database" / "hosts.umn.internal"
DOMAINS_PATH = ROOT / "database" / "domains.json"
CREDENTIALS_DIR = ROOT / "database" / "credentials"
MAILBOXES_PATH = ROOT / "database" / "mailboxes.json"
MAIL_CA_CERT_PATH = ROOT / "runtime" / "umn-mail-ca.crt"
PASSWORD_RESETS_PATH = ROOT / "database" / "password_resets.json"
RESET_JOB_PATH = ROOT / "database" / "reset-job.json"
PASSWORD_RESET_TTL_SECONDS = 1800
RESET_BASE_URL = os.environ.get("UMN_RESET_BASE_URL", "http://api.umn.internal:8787").rstrip("/")
DOMAIN = os.environ.get("UMN_DOMAIN", "umn.internal").strip(".")
ADMIN_IP = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")
BRANCH = os.environ.get("GITHUB_REF_NAME", "main")
LOCK = threading.RLock()
PERSIST_LOCK = threading.RLock()
LAST_HEARTBEAT_COMMIT = 0.0
LIVE_LOGS = {}
LIVE_LOGS_LOCK = threading.RLock()
SSH_SESSIONS = {}
SSH_SESSIONS_LOCK = threading.RLock()
SSH_SESSION_TTL_SECONDS = 900
GITHUB_TOKEN_CACHE = {}
GITHUB_TOKEN_LOCK = threading.RLock()
RESET_JOBS = {}
RESET_JOBS_LOCK = threading.RLock()
RESET_ACTIVE_JOB = None
app = Flask(__name__)
# Reset tokens are bearer credentials in URL paths; suppress Werkzeug access logs so tokens never enter Actions logs.
logging.getLogger("werkzeug").disabled = True
_dashboard_password = os.environ.get("UMN_DASHBOARD_PASSWORD", "")
app.secret_key = hashlib.sha256(("UMN-DASHBOARD:" + _dashboard_password).encode()).hexdigest()
# Dashboard is served only over the encrypted Tailscale tailnet (private HTTP endpoint).
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=False, SESSION_COOKIE_SAMESITE="Lax")

INSTANCE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{5,100}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
DASHBOARD_URL_RE = re.compile(r"^https://[A-Za-z0-9-]+\.trycloudflare\.com$")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_json(path, default):
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Refusing to overwrite invalid UMN database file: {path}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Invalid UMN database structure in {path}")
    return value


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def run_git(*args, check=True):
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=30,
    )


def run_git_at(directory, *args, check=True):
    return subprocess.run(
        ["git", *args],
        cwd=directory,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=45,
    )


def _persist_paths(paths, message):
    relative = [str(path.relative_to(ROOT)) for path in paths]
    last_error = None

    # Start every write from the current remote branch. Never force-push and
    # never reset the live runtime checkout (it contains live database writes).
    for attempt in range(8):
        worktree_root = None
        worktree = None
        try:
            fetched = run_git("fetch", "--prune", "origin", BRANCH, check=False)
            if fetched.returncode != 0:
                detail = (fetched.stderr or fetched.stdout or "git fetch failed").strip()
                raise RuntimeError(f"Unable to refresh Admin database branch: {detail[:700]}")

            # Git creates the actual checkout directory. Keeping a separate
            # parent directory avoids stale path collisions and lets cleanup
            # remove only this transaction's temporary files.
            worktree_root = Path(tempfile.mkdtemp(prefix="umn-db-txn-"))
            worktree = worktree_root / "checkout"
            base_ref = f"refs/remotes/origin/{BRANCH}"
            added = run_git("worktree", "add", "--detach", str(worktree), base_ref, check=False)
            if added.returncode != 0:
                detail = (added.stderr or added.stdout or "git worktree add failed").strip()
                # A stale administrative entry can be left by a runner
                # interruption. Prune only missing worktree metadata, then
                # retry the add once without touching any checked-out files.
                run_git("worktree", "prune", "--expire", "now", check=False)
                added = run_git("worktree", "add", "--detach", str(worktree), base_ref, check=False)
                if added.returncode != 0:
                    detail2 = (added.stderr or added.stdout or detail).strip()
                    raise RuntimeError(
                        f"Unable to create isolated Admin database worktree: {detail2[:700]}"
                    )

            for name in relative:
                source = ROOT / name
                destination = worktree / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                if source.is_file():
                    shutil.copy2(source, destination)
                elif destination.exists():
                    destination.unlink()

            staged = run_git_at(worktree, "add", "--", *relative, check=False)
            if staged.returncode != 0:
                detail = (staged.stderr or staged.stdout or "git add failed").strip()
                raise RuntimeError(f"Unable to stage Admin database update: {detail[:500]}")

            diff = run_git_at(worktree, "diff", "--cached", "--quiet", check=False)
            if diff.returncode == 0:
                return

            run_git_at(worktree, "config", "user.name", "UMN Admin Bot")
            run_git_at(worktree, "config", "user.email",
                       "41898282+github-actions[bot]@users.noreply.github.com")
            run_git_at(worktree, "commit", "-m", message)

            pushed = run_git_at(worktree, "push", "origin",
                                 f"HEAD:refs/heads/{BRANCH}", check=False)
            if pushed.returncode == 0:
                return

            detail = (pushed.stderr or pushed.stdout or "git push failed").strip()
            lowered = detail.lower()
            rejected = any(marker in lowered for marker in (
                "non-fast-forward", "fetch first", "failed to push some refs",
                "rejected", "stale info", "cannot lock ref"
            ))
            transient = any(marker in lowered for marker in (
                "connection reset", "connection timed out", "operation timed out",
                "remote end hung up", "http 500", "http 502", "http 503", "http 504",
                "http 429", "internal server error", "bad gateway",
                "service unavailable", "the requested url returned error: 500",
                "could not resolve host", "network is unreachable", "remote: server error"
            ))
            last_error = RuntimeError(f"GitHub database push failed: {detail[:700]}")
            if not (rejected or transient):
                raise last_error
            if attempt < 7:
                app.logger.warning(
                    "Admin database push retry %s/8 (rejected=%s, transient=%s): %s",
                    attempt + 1, rejected, transient, detail[:300]
                )
                time.sleep(min(attempt + 1, 6))
                continue
            raise last_error
        except Exception as exc:
            last_error = exc
            message_text = str(exc).lower()
            transient = isinstance(exc, subprocess.TimeoutExpired) or any(marker in message_text for marker in (
                "http 500", "http 502", "http 503", "http 504", "http 429",
                "internal server error", "bad gateway", "service unavailable",
                "connection reset", "connection timed out", "could not resolve host",
                "network is unreachable", "unable to refresh admin database branch",
                "remote end hung up", "operation timed out"
            ))
            if transient and attempt < 7:
                app.logger.warning(
                    "Admin database persistence retry %s/8 from latest remote snapshot: %s",
                    attempt + 1, str(exc)[:350]
                )
                time.sleep(min(attempt + 1, 6))
                continue
            app.logger.exception("Database persistence failed for %s", relative)
            raise
        finally:
            if worktree is not None:
                try:
                    run_git("worktree", "remove", "--force", str(worktree), check=False)
                except Exception:
                    # A successful remote push must remain successful even if
                    # local temp-worktree cleanup encounters an OS/timeout error.
                    app.logger.warning("Temporary Admin database worktree cleanup will be completed by prune.", exc_info=True)
            if worktree_root is not None:
                shutil.rmtree(worktree_root, ignore_errors=True)

    raise last_error or RuntimeError("Admin database persistence exhausted all safe retries.")


def persist_paths(paths, message):
    # Serialize all Git pushes from dashboard/API threads to avoid races.
    with PERSIST_LOCK:
        return _persist_paths(paths, message)


def tailscale_tags(remote_ip):
    # Prefer the local Tailscale peer map: it is already synchronized on this
    # node and avoids a separate WhoIs lookup racing peer registration.
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=True,
        )
        data = json.loads(result.stdout)
        peers = data.get("Peer", {})
        if isinstance(peers, dict):
            for peer in peers.values():
                if not isinstance(peer, dict):
                    continue
                addresses = peer.get("TailscaleIPs", [])
                if isinstance(addresses, list) and remote_ip in {str(item) for item in addresses}:
                    tags = peer.get("Tags", [])
                    if isinstance(tags, list) and tags:
                        return {str(item) for item in tags}
    except Exception as exc:
        app.logger.debug("Local Tailscale peer-map lookup failed for %s: %s", remote_ip, exc)

    # Fallback to the control-plane WhoIs lookup when the peer is not present
    # in the local status snapshot.
    try:
        result = subprocess.run(
            ["tailscale", "whois", "--json", remote_ip],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=True,
        )
        data = json.loads(result.stdout)
    except Exception as exc:
        app.logger.warning("Unable to identify Tailscale tags for peer %s: %s", remote_ip, exc)
        return set()

    found = set()

    def walk(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key.lower() == "tags" and isinstance(child, list):
                    found.update(str(item) for item in child)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(data)
    return found


def normalized_remote_ip():
    raw = request.remote_addr or ""
    try:
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(address), address
    except ValueError:
        abort(403, description="Request did not originate from a valid Tailscale peer.")


def require_tag(required_tag):
    remote_text, remote = normalized_remote_ip()
    if not isinstance(remote, ipaddress.IPv4Address) or remote not in ipaddress.ip_network("100.64.0.0/10"):
        abort(403, description="UMN API accepts only Tailscale IPv4 peers.")
    tags = tailscale_tags(remote_text)
    if required_tag not in tags:
        app.logger.warning(
            "Rejected Tailscale peer %s: required=%s observed=%s",
            remote_text, required_tag, sorted(tags)
        )
        abort(403, description=f"Tailscale peer {remote_text} does not have required tag {required_tag}.")
    return remote_text


def load_registry():
    data = read_json(DB_PATH, {"schema_version": 1, "updated_at": None, "instances": {}})
    if not isinstance(data.get("instances"), dict):
        raise RuntimeError("Invalid UMN instance registry: instances must be an object")
    return data


def load_domains():
    data = read_json(DOMAINS_PATH, {"schema_version": 1, "updated_at": None, "domains": {}})
    if not isinstance(data.get("domains"), dict):
        raise RuntimeError("Invalid UMN custom-domain registry: domains must be an object")
    return data


def load_commands():
    data = read_json(COMMANDS_PATH, {"schema_version": 1, "updated_at": None, "commands": []})
    if not isinstance(data.get("commands"), list):
        raise RuntimeError("Invalid UMN command queue: commands must be a list")
    return data


def load_password_resets():
    data = read_json(PASSWORD_RESETS_PATH, {"schema_version": 1, "tokens": {}})
    if not isinstance(data.get("tokens"), dict):
        raise RuntimeError("Invalid password reset token database")
    return data


def lookup_password_reset(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{171}", str(token)):
        abort(404)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    store = load_password_resets()
    entry = store.get("tokens", {}).get(digest)
    if not isinstance(entry, dict) or entry.get("used") or int(entry.get("expires_at_epoch", 0)) <= int(time.time()):
        abort(404)
    return digest, store, entry

@app.errorhandler(404)
def custom_not_found(error):
    # Keep reset-link failures uniform: do not reveal whether a token was
    # malformed, unknown, expired, or already consumed.
    if request.path == "/reset" or request.path.startswith("/reset/"):
        response = app.make_response("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer">
<title>Reset link unavailable</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;
font:16px system-ui,-apple-system,Segoe UI,sans-serif;background:#0b1020;color:#edf3ff}
main{width:min(100%,560px);padding:32px;border:1px solid #344968;border-radius:20px;background:#182641}
.mark{width:48px;height:48px;display:grid;place-items:center;border-radius:14px;background:#3a2940;color:#ffb6c2;font-size:25px}
h1{margin:22px 0 10px;font-size:25px}p{color:#b9c9e5;line-height:1.65}
.note{margin-top:22px;padding:14px;border-radius:12px;background:#101b30;color:#d6e2f5;font-size:14px}
</style></head><body><main><div class="mark">!</div><h1>This password reset link is unavailable</h1>
<p>This link does not exist, has expired, or has already been used. For your security, each reset link can be used only once and is valid for 30 minutes.</p>
<div class="note">Return to the DASHBIRD Admin dashboard and generate a new <strong>Reset password</strong> link.</div>
</main></body></html>""")
        response.status_code = 404
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response
    return error


@app.errorhandler(500)
def api_internal_error(error):
    # Keep production debugging safe: log the full traceback server-side, but
    # return a small structured response to private API clients. Never enable
    # Flask's interactive debugger on the Admin node.
    original = getattr(error, "original_exception", None)
    if original is not None:
        app.logger.error(
            "Unhandled UMN API exception on %s %s",
            request.method, request.path,
            exc_info=(type(original), original, original.__traceback__),
        )
    else:
        app.logger.error("HTTP 500 on %s %s", request.method, request.path)
    if request.path.startswith("/api/v1/") or request.path.startswith("/dashboard/"):
        response = jsonify({
            "ok": False,
            "error": "admin_internal_error",
            "message": "The Admin operation failed unexpectedly. The full traceback is recorded in logs/umn-api.log and the Admin Actions diagnostics.",
        })
        response.status_code = 500
        response.headers["Cache-Control"] = "no-store"
        return response
    return error


def admin_state_snapshot(instance):
    fields = (
        "instance_id", "account_login", "account_id", "actor", "actor_id",
        "repository", "repository_id", "run_id", "run_attempt", "workflow",
        "workflow_ref", "ref", "sha", "event_name", "java_version",
        "tailscale_ip", "dns_name", "minecraft_address", "dashboard_url",
        "server_software", "minecraft_version", "status", "registered_at",
        "last_seen", "revoked", "locked", "lock_reason", "lock_updated_at",
        "lock_updated_by", "policy_version", "resetted", "reset_at", "reset_reason",
    )
    return {key: instance.get(key) for key in fields}


def signed_domain_assignment(instance, entry, registry):
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Domain authorization signing key is not configured.")
    now = int(time.time())
    payload = {
        "iss": "umn-admin-domain",
        "aud": "umn-owner-domain",
        "iat": now,
        "jti": secrets.token_hex(16),
        "instance_id": str(instance.get("instance_id", "")),
        "repository_id": str(instance.get("repository_id", "")),
        "account_id": str(instance.get("account_id", "")),
        "fqdn": str(entry.get("fqdn", "")),
        "registration_epoch": int(registry.get("registration_epoch", 1)),
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def signed_policy_token(instance, registry):
    # GitHub Actions secrets may be stored either as a real multiline PEM or
    # as a single string containing literal "\\n" sequences. Normalize both.
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Policy signing key is not configured.")
    now = int(time.time())
    state = admin_state_snapshot(instance)
    state_hash = hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    payload = {
        "iss": "umn-admin-policy", "aud": "umn-runner-policy", "iat": now,
        # A short but practical validity window tolerates brief runner scheduling
        # delays; cached policies still never authorize startup without live Admin.
        "exp": now + 60, "jti": secrets.token_hex(16),
        "instance_id": str(instance.get("instance_id", "")),
        "repository_id": str(instance.get("repository_id", "")),
        "registered": not bool(instance.get("resetted") or instance.get("unregistered")),
        "unregistered": bool(instance.get("unregistered", instance.get("resetted", False))),
        "locked": bool(instance.get("locked", False)),
        "revoked": bool(instance.get("revoked", False)),
        "policy_version": int(instance.get("policy_version", 1)),
        "registration_epoch": int(registry.get("registration_epoch", 1)),
        "lock_reason": str(instance.get("lock_reason", "")),
        "status": str(instance.get("status", "unknown")),
        "resetted": bool(instance.get("resetted", False)),
        "admin_state_sha256": state_hash,
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def write_hosts(registry):
    lines = ["# Managed by server/umn_api.py. Do not edit by hand."]
    if ADMIN_IP:
        lines.append(f"{ADMIN_IP} admin.{DOMAIN} api.{DOMAIN} mail.{DOMAIN} {DOMAIN}")
    instances = registry.get("instances", {})
    custom_domains = load_domains().get("domains", {})
    for instance_id, instance in instances.items():
        if instance.get("status") not in {"starting", "online"}:
            continue
        ip = instance.get("tailscale_ip", "")
        name = instance.get("dns_name", "")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (isinstance(address, ipaddress.IPv4Address)
                and address in ipaddress.ip_network("100.64.0.0/10")):
            continue
        aliases = []
        if name and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
            aliases.append(name)
        custom = custom_domains.get(instance_id, {})
        fqdn = str(custom.get("fqdn", "")).lower() if isinstance(custom, dict) else ""
        if (isinstance(custom, dict) and custom.get("status") == "active"
                and fqdn.endswith(f".mc.{DOMAIN.lower()}")
                and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.mc\." + re.escape(DOMAIN.lower()), fqdn)):
            aliases.append(fqdn)
        if aliases:
            lines.append(f"{ip} {' '.join(dict.fromkeys(aliases))}")
    HOSTS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def commit_registry(message, include_hosts=True):
    paths = [DB_PATH]
    if include_hosts:
        paths.append(HOSTS_PATH)
    persist_paths(paths, message)


def github_installation_token(repository):
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not app_id.isdigit() or not private_key:
        raise RuntimeError("GitHub App credentials are not configured in the existing Admin environment.")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": int(app_id)},
                         private_key, algorithm="RS256")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {app_jwt}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    installation_response = requests.get(
        f"https://api.github.com/repos/{repository}/installation",
        headers=headers, timeout=15
    )
    if installation_response.status_code != 200:
        raise RuntimeError(
            f"GitHub App installation lookup failed for {repository} "
            f"(HTTP {installation_response.status_code})."
        )
    installation_id = int(installation_response.json().get("id", 0))
    if not installation_id:
        raise RuntimeError("GitHub App installation ID was not returned.")
    with GITHUB_TOKEN_LOCK:
        cache_key = (installation_id, repository.lower())
        cached = GITHUB_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > time.time() + 120:
            return cached[0]
    token_response = requests.post(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        headers=headers, json={"repositories": [repository.split("/", 1)[1]]},
        timeout=15
    )
    if token_response.status_code not in (200, 201):
        raise RuntimeError(
            f"GitHub App installation token creation failed "
            f"(HTTP {token_response.status_code})."
        )
    token_data = token_response.json()
    permissions = token_data.get("permissions", {})
    if permissions and permissions.get("actions") not in ("write", "admin"):
        raise RuntimeError("The installed GitHub App does not have Actions: write permission.")
    token = str(token_data.get("token", ""))
    if not token:
        raise RuntimeError("GitHub App did not return an installation access token.")
    try:
        expires_at = datetime.fromisoformat(str(token_data.get("expires_at", "")).replace("Z", "+00:00")).timestamp()
    except Exception:
        expires_at = time.time() + 3300
    with GITHUB_TOKEN_LOCK:
        GITHUB_TOKEN_CACHE[(installation_id, repository.lower())] = (token, expires_at)
    return token


def cancel_hosting_workflow_run(repository, run_id, headers):
    run_url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    current = requests.get(run_url, headers=headers, timeout=15)
    if current.status_code == 200 and current.json().get("status") == "completed":
        return current.json()
    if current.status_code not in (200, 404, 410):
        raise RuntimeError(f"Unable to inspect active Hosting workflow {run_id} (HTTP {current.status_code}).")
    cancelled = requests.post(run_url + "/cancel", headers=headers, timeout=20)
    if cancelled.status_code not in (202, 409, 404):
        raise RuntimeError(f"GitHub rejected cancellation of Hosting workflow {run_id} (HTTP {cancelled.status_code}).")
    deadline = time.time() + 90
    while time.time() < deadline:
        status = requests.get(run_url, headers=headers, timeout=15)
        if status.status_code in (404, 410):
            return {"id": run_id, "status": "completed", "conclusion": "not_found"}
        if status.status_code != 200:
            raise RuntimeError(f"Unable to verify Hosting workflow cancellation {run_id} (HTTP {status.status_code}).")
        result = status.json()
        if result.get("status") == "completed":
            return result
        time.sleep(2)
    raise RuntimeError(f"Hosting workflow {run_id} did not finish after cancellation within 90 seconds.")


def cancel_active_hosting_workflows(instance):
    repository = str(instance.get("repository", ""))
    if not REPOSITORY_RE.fullmatch(repository):
        raise RuntimeError("Registered repository identity is invalid.")
    ref = str(instance.get("ref") or "refs/heads/main")
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    elif ref.startswith("refs/tags/"):
        ref = ref[len("refs/tags/"):]
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    response = requests.get(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/runs",
        headers=headers, params={"per_page": 50, "branch": ref}, timeout=20
    )
    if response.status_code != 200:
        raise RuntimeError(f"Unable to inspect active Hosting workflows for STOP (HTTP {response.status_code}).")
    active = [
        item for item in response.json().get("workflow_runs", [])
        if str(item.get("status", "")).lower() in {"queued", "in_progress", "waiting", "requested", "pending"}
        and str(item.get("head_branch", "")) == ref
        and str(item.get("event", "")) in {"workflow_dispatch", "push"}
    ]
    completed = []
    for item in active:
        result = cancel_hosting_workflow_run(repository, str(item.get("id", "")), headers)
        completed.append({
            "run_id": result.get("id") or item.get("id"),
            "conclusion": result.get("conclusion") or "cancelled",
            "html_url": result.get("html_url") or item.get("html_url"),
        })
    return completed


def dispatch_instance_start(instance):
    repository = str(instance.get("repository", ""))
    if not REPOSITORY_RE.fullmatch(repository):
        raise RuntimeError("Registered repository identity is invalid.")
    ref = str(instance.get("ref") or "refs/heads/main")
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    elif ref.startswith("refs/tags/"):
        ref = ref[len("refs/tags/"):]
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,255}", ref) or ".." in ref:
        ref = "main"
    java_version = str(instance.get("java_version") or "21")
    if java_version not in {"8", "17", "21", "25"}:
        java_version = "21"
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    # The registry's last run_id can be stale after Reset All or an interrupted
    # Admin session. Query the exact Hosting wrapper workflow, not all repo runs,
    # before dispatching so an active runner is reused instead of duplicated.
    response = requests.get(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/runs",
        headers=headers, params={"per_page": 50, "branch": ref}, timeout=20
    )
    if response.status_code != 200:
        raise RuntimeError(f"Unable to inspect active Hosting workflows (HTTP {response.status_code}).")
    active_statuses = {"queued", "in_progress", "waiting", "requested", "pending"}
    active_runs = [
        item for item in response.json().get("workflow_runs", [])
        if str(item.get("status", "")).lower() in active_statuses
        and str(item.get("head_branch", "")) == ref
        and str(item.get("event", "")) in {"workflow_dispatch", "push"}
    ]

    reset_state = bool(instance.get("resetted") or instance.get("unregistered"))
    if reset_state and active_runs:
        reset_at = None
        try:
            reset_at = datetime.fromisoformat(str(instance.get("reset_at", "")).replace("Z", "+00:00"))
        except Exception:
            pass
        pre_reset = []
        post_reset = []
        for item in active_runs:
            try:
                created = datetime.fromisoformat(str(item.get("created_at", "")).replace("Z", "+00:00"))
            except Exception:
                created = None
            if reset_at is not None and created is not None and created > reset_at:
                post_reset.append(item)
            else:
                pre_reset.append(item)
        for item in pre_reset:
            cancel_hosting_workflow_run(repository, str(item.get("id", "")), headers)
        active_runs = post_reset

    if active_runs:
        previous_id = str(instance.get("run_id", ""))
        chosen = next((item for item in active_runs if str(item.get("id", "")) == previous_id), None)
        if chosen is None:
            chosen = max(active_runs, key=lambda item: str(item.get("created_at", "")))
        for duplicate in active_runs:
            if str(duplicate.get("id", "")) != str(chosen.get("id", "")):
                cancel_hosting_workflow_run(repository, str(duplicate.get("id", "")), headers)
        return {
            "workflow_run_id": chosen.get("id"),
            "html_url": chosen.get("html_url") or f"https://github.com/{repository}/actions/runs/{chosen.get('id')}",
            "ref": ref,
            "already_active": True,
            "active_workflow_count": 1,
        }

    # Fall back to the last registered run ID in case GitHub's workflow-scoped
    # listing is briefly delayed immediately after dispatch.
    previous_run_id = str(instance.get("run_id", ""))
    if previous_run_id.isdigit():
        previous = requests.get(
            f"https://api.github.com/repos/{repository}/actions/runs/{previous_run_id}",
            headers=headers, timeout=15
        )
        if previous.status_code == 200 and str(previous.json().get("status", "")).lower() in active_statuses:
            previous_data = previous.json()
            if not reset_state:
                return {
                    "workflow_run_id": previous_data.get("id") or int(previous_run_id),
                    "html_url": previous_data.get("html_url") or f"https://github.com/{repository}/actions/runs/{previous_run_id}",
                    "ref": ref,
                    "already_active": True,
                }
            cancel_hosting_workflow_run(repository, previous_run_id, headers)
        elif previous.status_code not in (200, 404, 410):
            raise RuntimeError(f"Unable to verify the previous GitHub Actions run (HTTP {previous.status_code}).")

    dispatched = requests.post(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/dispatches",
        headers=headers,
        json={"ref": ref, "inputs": {"session_minutes": "300", "java_version": java_version}},
        timeout=20
    )
    if dispatched.status_code not in (200, 201, 204):
        detail = dispatched.text[:500].replace("\\n", " ")
        raise RuntimeError(f"GitHub workflow dispatch failed (HTTP {dispatched.status_code}): {detail}")
    try:
        result = dispatched.json() if dispatched.content else {}
    except ValueError:
        result = {}
    return {
        "workflow_run_id": result.get("workflow_run_id"),
        "html_url": result.get("html_url") or f"https://github.com/{repository}/actions",
        "ref": ref,
        "already_active": False,
    }

@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "UMN Central Registry",
        "domain": DOMAIN,
        "time": utc_now(),
    })


# UMN Persistent Tailscale state API
# GitHub Actions authenticates with short-lived OIDC tokens; no Hosting secret is required.
TAILSCALE_STATE_DIR = ROOT / "database" / "tailscale-devices"
TAILSCALE_STATE_AUDIENCE = "urn:umn-tailscale-state-v1"
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_OIDC_JWKS = "https://token.actions.githubusercontent.com/.well-known/jwks"
GITHUB_OIDC_CLIENT = jwt.PyJWKClient(GITHUB_OIDC_JWKS, cache_keys=True)


def approved_runner_workflow(claims):
    """Allow only the first-party Hosting wrapper or its pinned reusable workflow."""
    event_name = str(claims.get("event_name", ""))
    if event_name not in {"workflow_dispatch", "workflow_call", "push"}:
        return False, "unsupported_event"
    if claims.get("ref") != "refs/heads/main":
        return False, "non_main_ref"
    workflow_ref = str(claims.get("workflow_ref", ""))
    job_workflow_ref = str(claims.get("job_workflow_ref", ""))
    dispatch_workflow = (
        "Iustin-dev2014/Minecraft-Hosting/.github/workflows/hosting-dispatch.yml@refs/heads/main"
        in workflow_ref
    )
    reusable_workflow = (
        "Iustin-dev2014/Minecraft-Hosting/.github/workflows/hosting-V1.19-umn.yml@refs/heads/main"
        in job_workflow_ref
        or "Iustin-dev2014/Minecraft-Hosting/.github/workflows/hosting-V1.19-umn.yml@refs/heads/main"
        in workflow_ref
    )
    # GitHub's OIDC workflow_ref can identify the called reusable workflow,
    # while job_workflow_ref identifies the reusable workflow itself. For a
    # push-triggered wrapper call, accept either exact, repository-qualified
    # first-party workflow identity; never accept an arbitrary push workflow.
    if event_name == "push" and not (dispatch_workflow or reusable_workflow):
        return False, "unapproved_push_workflow"
    if not (dispatch_workflow or reusable_workflow):
        return False, "unapproved_workflow"
    return True, "approved"


def verify_runner_oidc():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        app.logger.warning("Rejected state request: missing Bearer authorization.")
        abort(403)
    token = header[7:].strip()
    if not token or len(token) > 20000:
        app.logger.warning("Rejected state request: invalid OIDC token length.")
        abort(403)
    try:
        signing_key = GITHUB_OIDC_CLIENT.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token, signing_key.key, algorithms=["RS256"],
            audience=TAILSCALE_STATE_AUDIENCE, issuer=GITHUB_OIDC_ISSUER,
            options={"require": ["exp", "iat", "jti", "sub"]},
            leeway=30,
        )
    except Exception as exc:
        app.logger.warning("Rejected invalid GitHub OIDC state request: %s", type(exc).__name__)
        abort(403)
    approved, reason = approved_runner_workflow(claims)
    if not approved:
        app.logger.warning(
            "Rejected GitHub OIDC state request: reason=%s event=%s ref=%s workflow_ref=%s job_workflow_ref=%s repository_id=%s",
            reason,
            str(claims.get("event_name", ""))[:40],
            str(claims.get("ref", ""))[:120],
            str(claims.get("workflow_ref", ""))[:240],
            str(claims.get("job_workflow_ref", ""))[:240],
            str(claims.get("repository_id", ""))[:40],
        )
        abort(403)
    return claims


def validate_state_identity(instance_id, payload, require_record):
    claims = verify_runner_oidc()
    repository_id = str(claims.get("repository_id", ""))
    repository = str(claims.get("repository", ""))
    owner_id = str(claims.get("repository_owner_id", ""))
    if not repository_id.isdigit() or instance_id != f"umn-{repository_id}":
        abort(403)
    if str(payload.get("repository_id", "")) != repository_id:
        abort(403)
    registry = load_registry()
    record = registry.get("instances", {}).get(instance_id)
    if require_record:
        if (not isinstance(record, dict)
                or str(record.get("repository_id", "")) != repository_id
                or str(record.get("repository", "")).lower() != repository.lower()
                or str(record.get("account_id", "")) != owner_id):
            abort(403)
    return claims, record


def tailscale_state_encryption_key():
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Admin state-encryption root is unavailable.")
    return hashlib.sha256(b"UMN-TAILSCALE-STATE-V1\0" + private_key.encode("utf-8")).digest()


def tailscale_state_path(instance_id):
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        abort(404)
    return TAILSCALE_STATE_DIR / f"{instance_id}.json"


@app.post("/get/tailscale-state/<instance_id>/restore")
def restore_tailscale_state(instance_id):
    payload = request.get_json(silent=True) or {}
    claims, record = validate_state_identity(instance_id, payload, require_record=False)
    path = tailscale_state_path(instance_id)
    if not path.is_file():
        # A previous runner may have registered a non-ephemeral Tailscale
        # node but failed before its encrypted state reached Admin. Detect that
        # orphan from this already-connected Admin peer map and refuse to let
        # Hosting silently register a second node with the same hostname.
        try:
            status = subprocess.run(
                ["tailscale", "status", "--json"], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=8, check=True,
            )
            peers = json.loads(status.stdout).get("Peer", {})
            for peer in (peers.values() if isinstance(peers, dict) else []):
                if str(peer.get("HostName", "")).split(".")[0] == instance_id:
                    return jsonify(
                        ok=False, error="orphaned_tailscale_device",
                        instance_id=instance_id,
                        device_id=str(peer.get("ID", "")),
                        tailscale_ips=[str(x) for x in (peer.get("TailscaleIPs") or [])],
                        message="A Tailscale device with this stable hostname already exists, but its encrypted state is missing. Remove that orphan from the tailnet before registering a replacement.",
                    ), 409
        except Exception:
            app.logger.exception("Could not check the tailnet for an orphaned Hosting device %s", instance_id)
            return jsonify(ok=False, error="orphan_check_unavailable", instance_id=instance_id), 503
        return jsonify(ok=False, error="state_not_found", instance_id=instance_id), 404
    if isinstance(record, dict) and (
            record.get("revoked")
            or str(record.get("repository_id", "")) != str(claims.get("repository_id", ""))
            or str(record.get("repository", "")).lower() != str(claims.get("repository", "")).lower()
            or str(record.get("account_id", "")) != str(claims.get("repository_owner_id", ""))):
        abort(403)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives import hashes
        envelope = read_json(path, {})
        if envelope.get("schema_version") != 1 or envelope.get("instance_id") != instance_id:
            raise ValueError("Invalid encrypted state envelope")
        nonce = __import__("base64").b64decode(envelope["nonce"], validate=True)
        ciphertext = __import__("base64").b64decode(envelope["ciphertext"], validate=True)
        state = AESGCM(tailscale_state_encryption_key()).decrypt(nonce, ciphertext, instance_id.encode())
        public_pem = str(payload.get("public_key", "")).encode("utf-8")
        if len(public_pem) > 10000:
            abort(400)
        public_key = serialization.load_pem_public_key(public_pem)
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
            abort(400)
        session_key = secrets.token_bytes(32)
        state_nonce = secrets.token_bytes(12)
        state_ciphertext = AESGCM(session_key).encrypt(state_nonce, state, instance_id.encode())
        wrapped_key = public_key.encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
        return jsonify(
            ok=True, instance_id=instance_id,
            wrapped_key=__import__("base64").b64encode(wrapped_key).decode("ascii"),
            nonce=__import__("base64").b64encode(state_nonce).decode("ascii"),
            ciphertext=__import__("base64").b64encode(state_ciphertext).decode("ascii"),
        )
    except HTTPException:
        raise
    except Exception as exc:
        # Keep the sensitive state and encryption material out of responses/logs,
        # but identify the failure class so operators can distinguish key mismatch,
        # malformed envelope, and invalid runner public-key requests.
        app.logger.exception(
            "Unable to restore persistent Tailscale state for %s (exception=%s)",
            instance_id, type(exc).__name__,
        )
        if type(exc).__name__ == "InvalidTag":
            return jsonify(ok=False, error="state_decryption_failed", detail="The stored encrypted state could not be authenticated with the current Admin encryption root."), 409
        if isinstance(exc, (ValueError, KeyError, TypeError)):
            return jsonify(ok=False, error="state_envelope_invalid", detail=type(exc).__name__), 422
        return jsonify(ok=False, error="state_restore_failed", detail=type(exc).__name__), 500


@app.put("/get/tailscale-state/<instance_id>")
def save_tailscale_state(instance_id):
    payload = request.get_json(silent=True) or {}
    claims, record = validate_state_identity(instance_id, payload, require_record=False)
    if isinstance(record, dict) and (
            record.get("revoked")
            or str(record.get("repository_id", "")) != str(claims.get("repository_id", ""))
            or str(record.get("repository", "")).lower() != str(claims.get("repository", "")).lower()
            or str(record.get("account_id", "")) != str(claims.get("repository_owner_id", ""))):
        abort(403)
    encoded = str(payload.get("state", ""))
    if not encoded or len(encoded) > 12 * 1024 * 1024:
        return jsonify(ok=False, error="invalid_state_size"), 413
    try:
        raw_state = __import__("base64").b64decode(encoded, validate=True)
        if not raw_state or len(raw_state) > 8 * 1024 * 1024:
            raise ValueError("State file size is outside the permitted range")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(tailscale_state_encryption_key()).encrypt(
            nonce, raw_state, instance_id.encode()
        )
        path = tailscale_state_path(instance_id)
        envelope = {
            "schema_version": 1,
            "instance_id": instance_id,
            "nonce": __import__("base64").b64encode(nonce).decode("ascii"),
            "ciphertext": __import__("base64").b64encode(ciphertext).decode("ascii"),
            "saved_at": utc_now(),
        }
        with LOCK:
            # Persist this security-critical blob with the GitHub Contents API.
            # The runner and Admin API can write the same branch concurrently;
            # a local git push/rebase is unsafe for this single-file transaction.
            repository = "Iustin-dev2014/Admin"
            token = github_installation_token(repository)
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            # Keep the repository path independent of the local state directory; tests may relocate that directory outside ROOT.
            repository_state_path = (Path("database") / path.relative_to(TAILSCALE_STATE_DIR.parent)).as_posix()
            content_url = f"https://api.github.com/repos/{repository}/contents/{repository_state_path}"
            encoded_content = __import__("base64").b64encode(
                (json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
            ).decode("ascii")
            saved = False
            for attempt in range(1, 7):
                current = requests.get(content_url, headers=headers, params={"ref": BRANCH}, timeout=20)
                if current.status_code == 200:
                    content_sha = str(current.json().get("sha", ""))
                    if not content_sha:
                        raise RuntimeError("GitHub did not return the existing encrypted-state file SHA.")
                elif current.status_code == 404:
                    content_sha = ""
                else:
                    raise RuntimeError(f"GitHub could not inspect the encrypted-state file (HTTP {current.status_code}).")
                body = {
                    "message": f"UMN: save encrypted Tailscale identity for {instance_id}",
                    "content": encoded_content,
                    "branch": BRANCH,
                }
                if content_sha:
                    body["sha"] = content_sha
                response = requests.put(content_url, headers=headers, json=body, timeout=30)
                if response.status_code in (200, 201):
                    saved = True
                    break
                if response.status_code not in (409, 422):
                    raise RuntimeError(f"GitHub rejected encrypted-state persistence (HTTP {response.status_code}).")
                time.sleep(min(attempt, 5))
            if not saved:
                raise RuntimeError("Encrypted-state file changed concurrently; GitHub Contents API retries were exhausted.")
            atomic_json(path, envelope)
        return jsonify(ok=True, saved=True, instance_id=instance_id, bytes=len(raw_state))
    except ValueError as exc:
        app.logger.warning("Rejected malformed Tailscale state for %s: %s", instance_id, exc)
        return jsonify(ok=False, error="invalid_state", detail=str(exc)[:240]), 400
    except RuntimeError as exc:
        app.logger.exception("Tailscale state persistence unavailable for %s", instance_id)
        return jsonify(ok=False, error="state_persistence_unavailable", detail=str(exc)[:300]), 503
    except Exception:
        app.logger.exception("Unable to persist Tailscale state for %s", instance_id)
        return jsonify(ok=False, error="state_persistence_failed"), 503


def ensure_owner_credentials(instance_id):
    """Provision a random private Owner hash; the plaintext is discarded."""
    path = CREDENTIALS_DIR / f"{instance_id}.json"
    if path.exists():
        users = read_json(path, {})
        owner = users.get("owner") if isinstance(users, dict) else None
        if (not isinstance(owner, dict) or owner.get("role") != "Owner"
                or not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner.get("password", "")))):
            raise RuntimeError("Private Owner credential record is invalid; refusing to overwrite it.")
        return users, False
    password = secrets.token_urlsafe(48)
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 260000).hex()
    users = {"owner": {"password": salt + "$" + digest, "role": "Owner"}}
    atomic_json(path, users)
    return users, True


def tailscale_share_api_key():
    # Device-share invitations require a user-owned Tailscale API key.
    # OAuth client tokens used for DNS and OIDC federation are not accepted.
    return os.environ.get("UMN_TS_USER_API_KEY", "").strip()


def tailscale_device_for_instance(instance):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    ip = str(instance.get("tailscale_ip", ""))
    hostname = str(instance.get("instance_id", ""))
    if not ip or not INSTANCE_ID_RE.fullmatch(hostname):
        raise RuntimeError("Registered runner identity is incomplete.")
    response = requests.get("https://api.tailscale.com/api/v2/tailnet/-/devices",
                            auth=(api_key, ""), timeout=20)
    if response.status_code != 200:
        raise RuntimeError(f"Tailscale device inventory returned HTTP {response.status_code}.")
    payload = response.json()
    devices = payload.get("devices", []) if isinstance(payload, dict) else payload
    matches = []
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        addresses = device.get("addresses") or device.get("tailscaleIPs") or []
        tags = device.get("tags") or []
        name = str(device.get("hostname") or device.get("name") or "").split(".")[0]
        if (name == hostname and ip in {str(value) for value in addresses}
                and "tag:umn-instance" in {str(value) for value in tags}
                and device.get("id")):
            matches.append(device)
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly one Tailscale device for {hostname} at {ip}; found {len(matches)}.")
    return str(matches[0]["id"])


def create_tailscale_share(instance_id, force=False):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            raise RuntimeError("Only a currently registered, non-revoked runner can be shared.")
        epoch = int(registry.get("registration_epoch", 1))
        previous = dict(instance.get("tailscale_share") or {})
        if (not force and previous.get("invite_id")
                and int(previous.get("registration_epoch", 0)) == epoch):
            return {"created": False, "invite_id": str(previous["invite_id"]),
                    "device_id": str(previous.get("device_id", ""))}
        device_ip = str(instance.get("tailscale_ip", ""))
        device_id = tailscale_device_for_instance(instance)
    base = "https://api.tailscale.com/api/v2"
    auth = (api_key, "")
    old_invite_id = str(previous.get("invite_id", ""))
    if old_invite_id:
        revoked = requests.delete(f"{base}/device-invites/{old_invite_id}",
                                  auth=auth, timeout=20)
        if revoked.status_code not in (200, 204, 404):
            raise RuntimeError(f"Tailscale could not revoke the previous share (HTTP {revoked.status_code}).")
    response = requests.post(
        f"{base}/device/{device_id}/device-invites", auth=auth,
        headers={"Content-Type": "application/json"},
        json=[{"multiUse": False, "allowExitNode": False}], timeout=20,
    )
    if response.status_code not in (200, 201):
        raise RuntimeError(f"Tailscale share creation returned HTTP {response.status_code}.")
    invites = response.json()
    invite = invites[0] if isinstance(invites, list) and invites else {}
    invite_url, invite_id = str(invite.get("inviteUrl", "")), str(invite.get("id", ""))
    if (not invite_id or not invite_url.startswith("https://login.tailscale.com/admin/invite/")):
        raise RuntimeError("Tailscale returned an invalid device-share invitation.")
    with LOCK:
        registry = load_registry()
        current = registry.get("instances", {}).get(instance_id)
        if (not current or current.get("revoked") or current.get("resetted")
                or current.get("unregistered")
                or int(registry.get("registration_epoch", 1)) != epoch
                or str(current.get("tailscale_ip", "")) != device_ip):
            try:
                requests.delete(f"{base}/device-invites/{invite_id}", auth=auth, timeout=20)
            finally:
                raise RuntimeError("Runner registration changed during share creation; invitation revoked.")
        current["tailscale_share"] = {
            "device_id": device_id, "invite_id": invite_id,
            "registration_epoch": epoch, "created_at": utc_now(), "accepted": False,
        }
        registry["updated_at"] = utc_now()
        atomic_json(DB_PATH, registry)
        commit_registry(f"UMN: create isolated Tailscale share for {instance_id}")
    return {"created": True, "invite_id": invite_id, "device_id": device_id,
            "invite_url": invite_url}


def get_tailscale_share_url(instance_id):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            raise RuntimeError("Runner is not currently eligible for sharing.")
        share = dict(instance.get("tailscale_share") or {})
        epoch = int(registry.get("registration_epoch", 1))
        if not share.get("invite_id") or int(share.get("registration_epoch", 0)) != epoch:
            raise RuntimeError("No current Tailscale share exists for this registration.")
        device_id, invite_id = str(share.get("device_id", "")), str(share.get("invite_id", ""))
    response = requests.get(f"https://api.tailscale.com/api/v2/device/{device_id}/device-invites",
                            auth=(api_key, ""), timeout=20)
    if response.status_code != 200:
        raise RuntimeError(f"Tailscale could not read device invitations (HTTP {response.status_code}).")
    invites = response.json()
    for invite in invites if isinstance(invites, list) else []:
        if str(invite.get("id", "")) == invite_id:
            url = str(invite.get("inviteUrl", ""))
            if url.startswith("https://login.tailscale.com/admin/invite/") and not invite.get("accepted"):
                return url
            if invite.get("accepted"):
                raise RuntimeError("This invitation was already accepted; regenerate only if access was lost.")
    raise RuntimeError("The current Tailscale invitation is no longer available. Generate a new share link.")


@app.post("/api/v1/register")
def register_instance():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    required = [
        "instance_id", "account_login", "account_id", "repository",
        "repository_id", "run_id", "run_attempt", "workflow",
    ]
    missing = [key for key in required if payload.get(key) in (None, "")]
    if missing:
        return jsonify({"ok": False, "error": "missing_fields", "fields": missing}), 400

    instance_id = str(payload["instance_id"])
    repository = str(payload["repository"])
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    if not REPOSITORY_RE.fullmatch(repository):
        return jsonify({"ok": False, "error": "invalid_repository"}), 400
    dashboard_url = str(payload.get("dashboard_url", ""))
    if dashboard_url and not DASHBOARD_URL_RE.fullmatch(dashboard_url):
        return jsonify({"ok": False, "error": "invalid_dashboard_url"}), 400

    supplied_ip = str(payload.get("tailscale_ip") or remote_ip)
    if supplied_ip != remote_ip:
        return jsonify({"ok": False, "error": "tailscale_ip_mismatch"}), 403

    now = utc_now()
    dns_name = f"{instance_id}.{DOMAIN}"
    with LOCK:
        registry = load_registry()
        instances = registry.setdefault("instances", {})
        old = instances.get(instance_id, {})
        if old.get("revoked"):
            return jsonify({"ok": False, "error": "revoked", "instance_id": instance_id}), 403
        if (old.get("resetted") or old.get("unregistered")) and str(payload.get("run_id", "")) == str(old.get("run_id", "")):
            return jsonify(ok=False, error="reset_requires_fresh_workflow_run",
                           message="This runner was reset by Admin. A new GitHub Actions workflow run is required before registration can be restored."), 409
        with RESET_JOBS_LOCK:
            active_reset = RESET_JOBS.get(RESET_ACTIVE_JOB) if RESET_ACTIVE_JOB else None
            if active_reset and active_reset.get("status") in {"queued", "running"}:
                return jsonify(ok=False, error="reset_in_progress",
                               message="Registration is paused until the active Reset All job finishes."), 423
        record = {
            "instance_id": instance_id,
            "locked": bool(old.get("locked", False)),
            "lock_reason": str(old.get("lock_reason", "")),
            "lock_updated_at": old.get("lock_updated_at"),
            "policy_version": int(old.get("policy_version", 1)),
            "account_login": str(payload["account_login"]),
            "account_id": str(payload["account_id"]),
            "actor": str(payload.get("actor", "")),
            "actor_id": str(payload.get("actor_id", "")),
            "repository": repository,
            "repository_id": str(payload["repository_id"]),
            "run_id": str(payload["run_id"]),
            "run_attempt": str(payload["run_attempt"]),
            "workflow": str(payload["workflow"]),
            "workflow_ref": str(payload.get("workflow_ref", "")),
            "ref": str(payload.get("ref", "")),
            "sha": str(payload.get("sha", "")),
            "event_name": str(payload.get("event_name", "")),
            "java_version": str(payload.get("java_version", "")),
            "tailscale_ip": remote_ip,
            "dns_name": dns_name,
            "minecraft_address": str(payload.get("minecraft_address", "")),
            "dashboard_url": dashboard_url,
            "server_software": str(payload.get("server_software", "")),
            "minecraft_version": str(payload.get("minecraft_version", "")),
            "status": "starting",
            "minecraft_status": str(payload.get("status", "starting")),
            "registered_at": old.get("registered_at", now),
            "last_seen": now,
            "revoked": False,
            "resetted": False,
            "unregistered": False,
            "reset_at": None,
            "reset_reason": "",
            "tailscale_share": old.get("tailscale_share", {}),
        }
        # A fresh registration clears RESETTED while retaining the private Owner hash.
        try:
            _, credential_created = ensure_owner_credentials(instance_id)
            instances[instance_id] = record
            registry["updated_at"] = now
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            persist_paths(
                [DB_PATH, HOSTS_PATH] + ([CREDENTIALS_DIR / f"{instance_id}.json"] if credential_created else []),
                f"UMN: register instance {instance_id}",
            )
        except Exception as exc:
            app.logger.exception("Central registration failed for %s", instance_id)
            return jsonify(ok=False, error="registration_persistence_failed",
                           detail=f"{type(exc).__name__}: {str(exc)[:700]}",
                           instance_id=instance_id), 503
    share_status = "pending"
    try:
        # First registration after boot or Reset All; ordinary workflow reruns reuse the invite.
        share_result = create_tailscale_share(instance_id, force=False)
        share_status = "created" if share_result.get("created") else "already_created"
    except Exception as exc:
        app.logger.warning("Automatic Tailscale share pending for %s: %s", instance_id, exc)
    return jsonify({"ok": True, "registered": True, "instance_id": instance_id, "dns_name": dns_name, "admin_time": now,
                    "locked": bool(record.get("locked")), "policy_version": int(record.get("policy_version", 1)),
                    "registration_epoch": int(registry.get("registration_epoch", 1)),
                    "tailscale_share": share_status})


@app.get("/api/v1/registration/status")
def registration_status():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    repository_id = request.args.get("repository_id", "")
    run_id = request.args.get("run_id", "")
    run_attempt = request.args.get("run_attempt", "")
    account_id = request.args.get("account_id", "")
    if (not INSTANCE_ID_RE.fullmatch(instance_id) or not repository_id.isdigit()
            or (run_id and not run_id.isdigit())
            or (run_attempt and not run_attempt.isdigit())):
        return jsonify(ok=False, error="invalid_identity"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=True, registered=False, authoritative=True), 404
        if str(record.get("repository_id", "")) != repository_id:
            return jsonify(ok=False, error="identity_conflict"), 409
        # A new GitHub-hosted runner has a new run_id and usually a new
        # Tailscale IP. Bind both only after the tagged peer proves the same
        # immutable GitHub repository AND account identity.
        if run_id and str(record.get("account_id", "")) != account_id:
            return jsonify(ok=False, error="account_identity_conflict"), 403
        if bool(record.get("resetted")) or bool(record.get("unregistered")):
            reset_response = jsonify(ok=True, registered=False, unregistered=True, resetted=True,
                                     authoritative=True, instance_id=instance_id,
                                     reason="fresh_registration_required",
                                     requires_new_run=bool(run_id and str(record.get("run_id", "")) == run_id))
            if run_id and str(record.get("run_id", "")) == run_id:
                return reset_response, 409
            return reset_response, 404
        changed = False
        if record.get("tailscale_ip") != remote_ip:
            record["tailscale_ip"] = remote_ip
            changed = True
        if run_id and str(record.get("run_id", "")) != run_id:
            record["run_id"] = run_id
            record["run_attempt"] = run_attempt or "1"
            record["status"] = "starting"
            changed = True
        elif run_id and run_attempt and str(record.get("run_attempt", "")) != run_attempt:
            record["run_attempt"] = run_attempt
            changed = True
        if changed:
            record["last_seen"] = utc_now()
            registry["updated_at"] = record["last_seen"]
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            commit_registry(f"UMN: refresh runner identity for {instance_id}")
        return jsonify(ok=True, registered=True, authoritative=True, instance_id=instance_id,
                       run_id=record.get("run_id", ""), dns_name=record.get("dns_name", ""),
                       locked=bool(record.get("locked")), lock_reason=record.get("lock_reason", ""),
                       resetted=bool(record.get("resetted", False)),
                       registered_at=record.get("registered_at"),
                       policy_version=int(record.get("policy_version", 1)),
                       registration_epoch=int(registry.get("registration_epoch", 1)))


def load_mailboxes():
    data = read_json(MAILBOXES_PATH, {"schema_version": 1, "updated_at": None, "mailboxes": {}})
    if not isinstance(data.get("mailboxes"), dict):
        raise RuntimeError("Invalid UMN mailbox registry.")
    return data


def stalwart_signing_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("UMN mail credential encryption key is unavailable.")
    key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("UMN mail credential encryption key is not a supported RSA key.")
    return key


def encrypt_mail_password(password):
    encrypted = stalwart_signing_key().public_key().encrypt(
        password.encode("utf-8"),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-MAILBOX-PASSWORD-v1"),
    )
    return base64.b64encode(encrypted).decode("ascii")


def decrypt_mail_password(ciphertext):
    encrypted = base64.b64decode(ciphertext, validate=True)
    return stalwart_signing_key().decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-MAILBOX-PASSWORD-v1"),
    ).decode("utf-8")


def stalwart_jmap(method, arguments):
    password = os.environ.get("STALWART_ADMIN_PASSWORD", "").strip()
    if len(password) < 24:
        raise RuntimeError("UMN Mail administrator credential is not configured.")
    response = requests.post(
        "http://127.0.0.1:8080/jmap/",
        auth=("admin", password),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        json={"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
              "methodCalls": [[method, arguments, "umn-mail"]]},
        timeout=30,
    )
    try:
        payload = response.json()
    except Exception as exc:
        raise RuntimeError(f"Stalwart returned non-JSON HTTP {response.status_code}.") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"Stalwart management API returned HTTP {response.status_code}: {str(payload)[:500]}")
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and item and item[0] == "error":
            raise RuntimeError("Stalwart management error: " + json.dumps(item[1], sort_keys=True)[:500])
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and len(item) >= 2 and item[0] == method:
            return item[1]
    raise RuntimeError(f"Stalwart did not return the expected {method} response.")


def find_stalwart_domain():
    query = stalwart_jmap("x:Domain/query", {"filter": {"name": "mail.umn.internal"}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if len(ids) != 1:
        raise RuntimeError(f"Expected one Stalwart mail.umn.internal domain, found {len(ids)}.")
    result = stalwart_jmap("x:Domain/get", {"ids": ids})
    items = result.get("list", []) if isinstance(result, dict) else []
    if len(items) != 1 or str(items[0].get("name", "")).lower() != "mail.umn.internal":
        raise RuntimeError("Stalwart default mail domain could not be verified.")
    return str(items[0]["id"])


def find_stalwart_account(localpart, domain_id):
    query = stalwart_jmap("x:Account/query", {"filter": {"name": localpart, "domainId": domain_id}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if not ids:
        return None
    result = stalwart_jmap("x:Account/get", {"ids": ids})
    items = result.get("list", []) if isinstance(result, dict) else []
    matches = [item for item in items if item.get("name") == localpart
               and str(item.get("domainId", "")) == domain_id]
    if len(matches) != 1:
        raise RuntimeError("Stalwart mailbox lookup returned an ambiguous account.")
    return matches[0]


def owner_mailbox_context(instance_id, remote_ip):
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        abort(400, description="Invalid UMN instance identity.")
    registry = load_registry()
    instance = registry.get("instances", {}).get(instance_id)
    if (not instance or instance.get("revoked") or instance.get("resetted")
            or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
        abort(403)
    account_id = str(instance.get("account_id", "")).strip()
    if not account_id:
        abort(409, description="This UMN instance has no verified Owner identity.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
        abort(409, description="The registered Owner identity cannot be used for mailbox provisioning.")
    return account_id


@app.get("/api/v1/mail/<instance_id>/ca")
def get_instance_mail_ca(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    owner_mailbox_context(instance_id, remote_ip)
    if not MAIL_CA_CERT_PATH.is_file():
        return jsonify(ok=False, error="mail_ca_unavailable"), 503
    response = app.response_class(MAIL_CA_CERT_PATH.read_text(encoding="utf-8"), mimetype="application/x-pem-file")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = 'attachment; filename="umn-mail-ca.crt"'
    return response


@app.get("/api/v1/mail/<instance_id>")
def get_instance_mailbox(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    with LOCK:
        data = load_mailboxes()
        entry = data.get("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict):
            return jsonify(ok=True, active=False, instance_id=instance_id, account_id=account_id)
        return jsonify(ok=True, active=entry.get("status") == "active",
                       email=entry.get("email"), status=entry.get("status"),
                       created_at=entry.get("created_at"), instance_id=instance_id,
                       account_id=account_id, server="mail.umn.internal",
                       imap_port=993, smtp_port=465)


@app.post("/api/v1/mail/<instance_id>")
def create_instance_mailbox(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    with LOCK:
        data = load_mailboxes()
        entries = data.setdefault("mailboxes", {})
        entry = entries.get(account_id)
        if isinstance(entry, dict) and entry.get("status") == "active":
            if bool((request.get_json(silent=True) or {}).get("recover")):
                try:
                    password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
                except Exception:
                    app.logger.exception("Unable to recover encrypted UMN mailbox credential for Owner %s", account_id)
                    return jsonify(ok=False, error="mail_credential_recovery_failed"), 503
                return jsonify(ok=True, created=False, recovered=True, email=entry.get("email"),
                               password=password, server="mail.umn.internal", imap_port=993, smtp_port=465)
            return jsonify(ok=True, created=False, active=True, email=entry.get("email"),
                           server="mail.umn.internal", imap_port=993, smtp_port=465)
        domain_id = find_stalwart_domain()
        localpart = "owner-" + account_id.lower()
        email_address = localpart + "@mail.umn.internal"
        if not isinstance(entry, dict):
            password = secrets.token_urlsafe(28)
            entry = {
                "instance_id": instance_id, "account_id": account_id,
                "email": email_address, "localpart": localpart,
                "password_ciphertext": encrypt_mail_password(password),
                "status": "pending", "created_at": utc_now(),
            }
            entries[account_id] = entry
            data["updated_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, data)
            try:
                persist_paths([MAILBOXES_PATH], f"UMN Mail: reserve mailbox for Owner {account_id}")
            except Exception:
                app.logger.exception("Unable to persist pending UMN mailbox reservation for Owner %s", account_id)
                return jsonify(ok=False, error="mailbox_persistence_unavailable"), 503
        else:
            password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
            email_address = str(entry.get("email", email_address))
            localpart = str(entry.get("localpart", localpart))
        try:
            account = find_stalwart_account(localpart, domain_id)
            if account is None:
                password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
                created = stalwart_jmap("x:Account/set", {
                    "create": {
                        "owner": {
                            "@type": "User",
                            "name": localpart,
                            "domainId": domain_id,
                            "description": "UMN Owner mailbox",
                            "credentials": {"0": {"@type": "Password", "secret": password}},
                            "aliases": {},
                            "roles": {"@type": "User"},
                            "permissions": {"@type": "Inherit"},
                            "quotas": {"maxDiskQuota": 1073741824},
                            "encryptionAtRest": {"@type": "Disabled"},
                        }
                    }
                })
                account = (created.get("created") or {}).get("owner")
                if not isinstance(account, dict) or not account.get("id"):
                    raise RuntimeError("Stalwart did not confirm the new mailbox account.")
            entry["stalwart_id"] = str(account.get("id"))
            entry["status"] = "active"
            entry["updated_at"] = utc_now()
            data["updated_at"] = entry["updated_at"]
            atomic_json(MAILBOXES_PATH, data)
            persist_paths([MAILBOXES_PATH], f"UMN Mail: activate mailbox for Owner {account_id}")
            password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
            return jsonify(ok=True, created=True, active=True, email=email_address,
                           password=password, server="mail.umn.internal",
                           imap_port=993, smtp_port=465)
        except Exception as exc:
            app.logger.exception("UMN mailbox provisioning failed for Owner %s", account_id)
            return jsonify(ok=False, error="mailbox_provisioning_failed",
                           message=str(exc)[:300]), 503


@app.get("/api/v1/domains/<instance_id>")
def get_instance_domain(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        domains = load_domains()
        entry = domains.get("domains", {}).get(instance_id)
        return jsonify(ok=True, domain=entry, suffix=f".mc.{DOMAIN}")


@app.post("/api/v1/domains/<instance_id>")
def apply_instance_domain(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    label = str(payload.get("label", "")).strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
        return jsonify(ok=False, error="invalid_domain_label",
                       message="Use 1-63 lowercase letters, digits or hyphens; the name cannot start or end with a hyphen."), 400
    fqdn = f"{label}.mc.{DOMAIN.lower()}"
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        if str(instance.get("account_id", "")).strip() == "":
            return jsonify(ok=False, error="owner_identity_missing"), 409
        domains = load_domains()
        entries = domains.setdefault("domains", {})
        for other_id, other in entries.items():
            if other_id != instance_id and isinstance(other, dict) and str(other.get("fqdn", "")).lower() == fqdn:
                return jsonify(ok=False, error="domain_taken", message="That Minecraft domain is already assigned to another UMN instance."), 409
        previous = copy.deepcopy(entries.get(instance_id))
        now = utc_now()
        entries[instance_id] = {
            "instance_id": instance_id,
            "account_id": str(instance.get("account_id", "")),
            "account_login": str(instance.get("account_login", "")),
            "label": label,
            "fqdn": fqdn,
            "status": "active",
            "progress": 100,
            "stage": "Published to private UMN DNS",
            "created_at": (previous or {}).get("created_at", now),
            "updated_at": now,
        }
        entries[instance_id]["authorization_token"] = signed_domain_assignment(instance, entries[instance_id], registry)
        domains["updated_at"] = now
        atomic_json(DOMAINS_PATH, domains)
        write_hosts(registry)
        try:
            persist_paths([DOMAINS_PATH, HOSTS_PATH], f"UMN: assign private Minecraft domain {fqdn} to {instance_id}")
        except Exception:
            if previous is None:
                entries.pop(instance_id, None)
            else:
                entries[instance_id] = previous
            atomic_json(DOMAINS_PATH, domains)
            write_hosts(registry)
            raise
    return jsonify(ok=True, domain=entries[instance_id], message="The private Minecraft domain is active.")


@app.post("/api/v1/heartbeat")
def heartbeat():
    global LAST_HEARTBEAT_COMMIT

    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400

    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "not_registered"}), 404
        if record.get("revoked"):
            return jsonify({"ok": False, "error": "revoked"}), 403

        peer_rebound = False
        if record.get("tailscale_ip") != remote_ip:
            # GitHub-hosted runners are ephemeral and can receive a new
            # Tailscale IPv4 address on a fresh workflow run. Permit rebinding
            # only when both the registered repository and account still match.
            same_repository = str(record.get("repository_id", "")) == str(payload.get("repository_id", ""))
            same_account = str(record.get("account_id", "")) == str(payload.get("account_id", ""))
            if not (same_repository and same_account):
                return jsonify({"ok": False, "error": "peer_mismatch"}), 403
            record["tailscale_ip"] = remote_ip
            record["peer_binding_persist_pending"] = True
            peer_rebound = True

        if record.get("locked"):
            record["last_seen"] = utc_now()
            record["status"] = "locked"
            registry["updated_at"] = record["last_seen"]
            atomic_json(DB_PATH, registry)
            if peer_rebound or record.get("peer_binding_persist_pending"):
                write_hosts(registry)
                record["peer_binding_persist_pending"] = False
                atomic_json(DB_PATH, registry)

                LAST_HEARTBEAT_COMMIT = time.time()
                try:
                    commit_registry(f"UMN: refresh peer binding for {instance_id}")
                except Exception:
                    record["peer_binding_persist_pending"] = True
                    atomic_json(DB_PATH, registry)
                    app.logger.warning("Peer binding persistence is pending for locked instance %s; heartbeat remains available.", instance_id, exc_info=True)
            return jsonify(ok=False, error="ACCESS DENIED", access_denied=True,
                           locked=True, policy_version=int(record.get("policy_version", 1))), 423
        record["last_seen"] = utc_now()
        reported_status = str(payload.get("status", "online")).lower()
        if reported_status not in {"starting", "online", "stopped", "offline"}:
            reported_status = "starting"
        record["minecraft_status"] = reported_status
        record["status"] = "resetted" if record.get("resetted") else reported_status
        record["minecraft_address"] = str(payload.get("minecraft_address", record.get("minecraft_address", "")))
        dashboard_url = str(payload.get("dashboard_url", record.get("dashboard_url", "")))
        if dashboard_url and DASHBOARD_URL_RE.fullmatch(dashboard_url):
            record["dashboard_url"] = dashboard_url
        record["server_software"] = str(payload.get("server_software", record.get("server_software", "")))
        record["minecraft_version"] = str(payload.get("minecraft_version", record.get("minecraft_version", "")))
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)

        # Liveness is runtime telemetry, not an administrative data change.
        # Keep it immediately visible to DASHBIRD and CoreDNS locally, but do
        # not generate a Git commit every two minutes. Persist only a verified
        # peer-identity rebind, which must survive an Admin restart.
        write_hosts(registry)
        if peer_rebound or record.get("peer_binding_persist_pending"):
            record["peer_binding_persist_pending"] = False
            atomic_json(DB_PATH, registry)
            try:
                commit_registry(f"UMN: refresh peer binding for {instance_id}")
            except Exception:
                record["peer_binding_persist_pending"] = True
                atomic_json(DB_PATH, registry)
                app.logger.warning(
                    "Peer-binding persistence is pending for %s; live heartbeat remains available.",
                    instance_id, exc_info=True
                )

    return jsonify({"ok": True, "instance_id": instance_id, "last_seen": record["last_seen"]})


@app.post("/api/v1/deregister")
def deregister_instance():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": True, "already_absent": True})
        if record.get("tailscale_ip") != remote_ip:
            return jsonify({"ok": False, "error": "peer_mismatch"}), 403
        if record.get("revoked"):
            return jsonify({"ok": True, "revoked": True, "instance_id": instance_id})
        # A runner that exits because of Reset All must retain the
        # RESETTED state; normal deregistration must not erase the reset label
        # or make the old registration appear healthy again.
        record["status"] = "resetted" if (record.get("resetted") or record.get("unregistered")) else "offline"
        record["minecraft_status"] = "offline"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: deregister instance {instance_id}")
    return jsonify({"ok": True, "deregistered": True, "instance_id": instance_id})


@app.get("/api/v1/instances")
def list_instances():
    require_tag("tag:umn-admin")
    registry = load_registry()
    return jsonify({
        "ok": True,
        "updated_at": registry.get("updated_at"),
        "instances": list(registry.get("instances", {}).values()),
    })


@app.post("/api/v1/instances/<instance_id>/revoke")
def revoke_instance(instance_id):
    require_tag("tag:umn-admin")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "not_found"}), 404
        record["revoked"] = True
        record["status"] = "revoked"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: revoke instance {instance_id}")
    return jsonify({"ok": True, "revoked": True, "instance_id": instance_id})


@app.post("/api/v1/commands")
def queue_command():
    require_tag("tag:umn-admin")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    command = str(payload.get("command", "")).lower()
    allowed = {"stop", "restart", "status"}
    if not INSTANCE_ID_RE.fullmatch(instance_id) or command not in allowed:
        return jsonify({"ok": False, "error": "invalid_command"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "instance_not_found"}), 404
        if record.get("locked"):
            return jsonify({"ok": False, "error": "ACCESS DENIED: runner is locked by Master Admin."}), 423
        if record.get("resetted") and command != "stop":
            return jsonify({"ok": False, "error": "UNAVAILABLE: instance is in RESETTED state."}), 423
        commands = load_commands()
        item = {
            "command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}",
            "instance_id": instance_id,
            "command": command,
            "created_at": utc_now(),
            "status": "queued",
        }
        commands.setdefault("commands", []).append(item)
        commands["updated_at"] = item["created_at"]
        atomic_json(COMMANDS_PATH, commands)
        persist_paths([COMMANDS_PATH], f"UMN: queue {command} for {instance_id}")
    return jsonify({"ok": True, "command": item})


@app.get("/api/v1/credentials")
def get_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record or record.get("revoked") or record.get("tailscale_ip") != remote_ip:
            abort(403)
        users, created = ensure_owner_credentials(instance_id)
        if created:
            persist_paths([CREDENTIALS_DIR / f"{instance_id}.json"],
                          f"UMN: bootstrap private Owner credentials for {instance_id}")
        return jsonify(ok=True, users=users, bootstrapped=created)


@app.post("/api/v1/credentials")
def save_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    users = payload.get("users")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not isinstance(users, dict) or not users or len(users) > 100:
        return jsonify(ok=False, error="invalid_credentials_payload"), 400
    for username, record in users.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}", str(username)) or not isinstance(record, dict):
            return jsonify(ok=False, error="invalid_user_record"), 400
        if record.get("role") not in {"Owner", "Admin", "Moderator"}:
            return jsonify(ok=False, error="invalid_user_role"), 400
        if not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(record.get("password", ""))):
            return jsonify(ok=False, error="invalid_password_hash"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        atomic_json(path, users)
        persist_paths([path], f"UMN: update private credentials for {instance_id}")
    return jsonify(ok=True, instance_id=instance_id, users=len(users))


@app.delete("/api/v1/credentials")
def delete_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        if path.exists():
            path.unlink()
            persist_paths([path], f"UMN: purge private credentials for {instance_id}")
    return jsonify(ok=True, deleted=True)


@app.post("/api/v1/logs")
def relay_instance_logs():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    run_id = str(payload.get("run_id", ""))
    repository_id = str(payload.get("repository_id", ""))
    source = str(payload.get("source", ""))
    content = str(payload.get("text", ""))
    if (not INSTANCE_ID_RE.fullmatch(instance_id)
            or not run_id.isdigit()
            or source not in {"agent", "dashboard", "tunnel", "minecraft", "workflow", "relay"}
            or not content or len(content) > 16000):
        return jsonify(ok=False, error="invalid_log_payload"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked")
                or not repository_id.isdigit()
                or str(instance.get("repository_id", "")) != repository_id
                or str(instance.get("run_id", "")) != run_id
                or instance.get("tailscale_ip") != remote_ip):
            return jsonify(ok=False, error="runner_identity_mismatch"), 403
    with LIVE_LOGS_LOCK:
        state = LIVE_LOGS.get(instance_id)
        if not isinstance(state, dict) or state.get("run_id") != run_id:
            state = {"run_id": run_id, "seq": 0, "events": []}
            LIVE_LOGS[instance_id] = state
        state["seq"] += 1
        state["events"].append({
            "seq": state["seq"], "time": utc_now(), "source": source, "text": content
        })
        # Keep a generous per-instance rolling window so the Admin dashboard
        # can receive the complete startup backlog before trimming older output.
        if len(state["events"]) > 3000:
            state["events"] = state["events"][-3000:]
        sequence = state["seq"]
    return jsonify(ok=True, sequence=sequence)


@app.get("/api/v1/commands/poll")
def poll_commands():
    require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    remote_ip, _ = normalized_remote_ip()
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance:
            return jsonify(ok=False, error="not_registered"), 404
        if instance.get("revoked"):
            return jsonify(ok=False, error="revoked"), 403
        if instance.get("tailscale_ip") != remote_ip:
            return jsonify(ok=False, error="peer_mismatch"), 409

        # A successful command poll is also proof that the runner agent is
        # alive. Refresh last_seen here so Reset All does not mistake a healthy
        # agent for an offline runner merely because its heartbeat is delayed.
        poll_seen_at = utc_now()
        instance["last_seen"] = poll_seen_at
        registry["updated_at"] = poll_seen_at
        atomic_json(DB_PATH, registry)
        # Polling refreshes in-memory/local liveness only. It must never
        # create GitHub commits; durable writes are reserved for state changes
        # and queued/delivered command transactions.
        commands = load_commands()
        pending = [] if instance.get("locked") else [
            item for item in commands.get("commands", [])
            if item.get("instance_id") == instance_id and item.get("status") == "queued"
            and (not instance.get("resetted") or item.get("command") == "end_session")
        ]
        for item in pending:
            item["status"] = "delivered"
            item["delivered_at"] = utc_now()
        if pending:
            commands["updated_at"] = utc_now()
            atomic_json(COMMANDS_PATH, commands)
            try:
                persist_paths([COMMANDS_PATH], f"UMN: deliver commands to {instance_id}")
            except Exception:
                # The runner has not received the response yet. Put commands
                # back into the queue locally so the next poll can retry safely.
                for item in pending:
                    item["status"] = "queued"
                    item.pop("delivered_at", None)
                commands["updated_at"] = utc_now()
                atomic_json(COMMANDS_PATH, commands)
                app.logger.warning("Command delivery persistence failed for %s; commands were re-queued for retry.", instance_id, exc_info=True)
                response = jsonify(ok=False, error="command_delivery_persistence_pending",
                                   message="Admin could not durably record command delivery yet; the runner will retry.")
                response.status_code = 503
                response.headers["Retry-After"] = "3"
                return response
    try:
        policy_token = signed_policy_token(instance, registry)
    except Exception as exc:
        app.logger.exception("Unable to issue signed Admin policy for %s", instance_id)
        return jsonify({"ok": False, "error": "policy_signing_unavailable",
                        "detail": f"{type(exc).__name__}: {str(exc)[:300]}"}), 503
    admin_state = admin_state_snapshot(instance)
    credential_update = None
    if instance.get("credential_update_pending"):
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        owner_hash = owner.get("password", "") if isinstance(owner, dict) else ""
        if not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner_hash)):
            return jsonify(ok=False, error="credential_update_unavailable"), 503
        credential_update = {
            "version": int(instance.get("credential_version", 1)),
            "owner_password_hash": owner_hash,
        }
    response = jsonify({"ok": True, "commands": pending, "locked": bool(instance.get("locked")),
                        "revoked": bool(instance.get("revoked")),
                        "lock_reason": instance.get("lock_reason", ""),
                        "policy_version": int(instance.get("policy_version", 1)),
                        "registration_epoch": int(registry.get("registration_epoch", 1)),
                        "admin_registry_updated_at": registry.get("updated_at"),
                        "admin_state": admin_state,
                        "credential_update": credential_update,
                        "policy_token": policy_token})
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/api/v1/credentials/ack")
def acknowledge_credential_update():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    version = payload.get("version")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not isinstance(version, int):
        return jsonify(ok=False, error="invalid_credential_ack"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        if int(instance.get("credential_version", 1)) != version:
            return jsonify(ok=False, error="credential_version_mismatch"), 409
        if instance.get("credential_update_pending"):
            instance["credential_update_pending"] = False
            instance["credential_update_acknowledged_at"] = utc_now()
            registry["updated_at"] = instance["credential_update_acknowledged_at"]
            atomic_json(DB_PATH, registry)
            commit_registry(f"UMN: acknowledge Owner password update for {instance_id}", include_hosts=False)
    return jsonify(ok=True, acknowledged=True, instance_id=instance_id, version=version)


def stale_instance_sweeper():
    while True:
        time.sleep(30)
        try:
            with LOCK:
                registry = load_registry()
                changed = False
                now = datetime.now(timezone.utc)
                for record in registry.get("instances", {}).values():
                    if record.get("status") in {"online", "starting"}:
                        try:
                            last = datetime.fromisoformat(record.get("last_seen", "").replace("Z", "+00:00"))
                            if (now - last).total_seconds() > 120:
                                record["status"] = "offline"
                                changed = True
                        except Exception:
                            record["status"] = "offline"
                            changed = True
                if changed:
                    registry["updated_at"] = utc_now()
                    atomic_json(DB_PATH, registry)
                    write_hosts(registry)
                    commit_registry("UMN: mark stale instances offline")
        except Exception as exc:
            app.logger.error("Stale-instance sweep failed: %s", exc)




def dashboard_authenticated():
    return bool(_dashboard_password) and session.get("umn_dashboard_authenticated") is True


def dashboard_csrf_ok(payload=None):
    supplied = (payload or {}).get("csrf") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("umn_dashboard_csrf", "")
    return bool(expected) and hmac.compare_digest(str(supplied), str(expected))



def close_ssh_session(session_id):
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.pop(session_id, None)
    if not state:
        return
    process = state.get("process")
    master_fd = state.get("master_fd")
    if process is not None and process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except Exception:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except Exception:
                pass
    if master_fd is not None:
        try:
            os.close(master_fd)
        except OSError:
            pass


def cleanup_ssh_sessions():
    now = time.time()
    with SSH_SESSIONS_LOCK:
        expired = [sid for sid, state in SSH_SESSIONS.items()
                   if now - float(state.get("last_activity", now)) > SSH_SESSION_TTL_SECONDS]
    for sid in expired:
        close_ssh_session(sid)


def ssh_session_sweeper():
    while True:
        try:
            cleanup_ssh_sessions()
        except Exception:
            app.logger.exception("SSH session cleanup failed.")
        time.sleep(30)


def tailscale_peer_is_online(instance):
    expected_ip = str(instance.get("tailscale_ip", "")).strip()
    expected_host = str(instance.get("instance_id", "")).strip()
    if not expected_ip or not expected_host:
        return False
    try:
        result = subprocess.run(["tailscale", "status", "--json"], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=8, check=True)
        data = json.loads(result.stdout)
        peers = data.get("Peer", {})
        if not isinstance(peers, dict):
            return False
        matches = []
        for peer in peers.values():
            if not isinstance(peer, dict):
                continue
            ips = peer.get("TailscaleIPs", [])
            hostname = str(peer.get("HostName", "")).split(".")[0]
            tags = peer.get("Tags", [])
            if (expected_ip in {str(value) for value in ips}
                    and hostname == expected_host
                    and "tag:umn-instance" in tags
                    and peer.get("Online") is True):
                matches.append(peer)
        return len(matches) == 1
    except Exception as exc:
        app.logger.warning("Unable to verify live Tailscale SSH peer for %s: %s", expected_host, exc)
        return False


DASHBOARD_LOGIN = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#10172b">
<title>DASHBIRD · Secure sign in</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(ellipse at 70% 0,#263d75,transparent 45%),#0b1020;color:#edf3ff;font:15px system-ui}.login{width:min(440px,92vw);padding:34px;border:1px solid #344968;border-radius:24px;background:linear-gradient(145deg,#182641,#111a2d);box-shadow:0 24px 80px #02061799}.mark{width:52px;height:52px;border-radius:17px;background:linear-gradient(135deg,#4de1d2,#6c8cff,#a78bfa);display:grid;place-items:center;color:#071426;font-size:25px;font-weight:950;margin-bottom:22px}h1{margin:0 0 8px;font-size:28px;letter-spacing:-.04em}p{color:#91a2c2;margin:0 0 22px}input,button{width:100%;padding:13px;border-radius:11px;font:inherit}input{background:#0b1427;color:white;border:1px solid #344968;margin:0 0 12px}button{background:linear-gradient(135deg,#577dff,#7665df);color:white;border:0;font-weight:800;cursor:pointer}.error{color:#ff9bad}</style></head><body><main class="login"><div class="mark">D</div><h1>DASHBIRD</h1><p>Master Admin · Private control plane</p><form method="post" action="/dashboard/login"><input type="password" name="password" placeholder="Admin session password" required autofocus><button type="submit">Secure sign in →</button></form>{error}</main></body></html>"""


DASHBOARD_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#10172b"><title>DASHBIRD · UMN Control</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131d33;--panel2:#182641;--line:#293b5c;--text:#edf3ff;--muted:#91a2c2;--cyan:#4de1d2;--blue:#6c8cff;--violet:#a78bfa;--green:#39d9a5;--amber:#ffc66d;--red:#ff6b83;--shadow:0 18px 55px #02061770}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 75% -15%,#273c75 0,transparent 42%),var(--bg);color:var(--text);font:14px Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
button,input,select{font:inherit}button{border:0;border-radius:11px;padding:10px 14px;background:linear-gradient(135deg,#577dff,#7665df);color:white;font-weight:750;cursor:pointer;transition:.18s transform,.18s filter}button:hover{filter:brightness(1.13);transform:translateY(-1px)}button:disabled{opacity:.42;cursor:not-allowed;transform:none}
button.ghost{background:#263653;color:#dce7ff;border:1px solid #3a5075}button.danger{background:linear-gradient(135deg,#f05c79,#b93659)}button.success{background:linear-gradient(135deg,#19b98d,#138b82)}button.warn{background:linear-gradient(135deg,#d99a37,#b86a32)}
input,select{background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px;min-width:0}input:focus,select:focus{outline:2px solid #6c8cff66;border-color:#7896ff}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.shell{display:grid;grid-template-columns:245px minmax(0,1fr);min-height:100vh}.side{position:sticky;top:0;height:100vh;padding:25px 17px;background:#0d1629eF;border-right:1px solid #263957;display:flex;flex-direction:column;gap:22px}
.brand{display:flex;align-items:center;gap:12px;padding:4px 8px}.brandmark{width:42px;height:42px;border-radius:14px;background:linear-gradient(135deg,var(--cyan),var(--blue),var(--violet));display:grid;place-items:center;color:#071426;font-size:21px;font-weight:950;box-shadow:0 8px 24px #4de1d233}.brand strong{font-size:17px;letter-spacing:.11em}.brand small{display:block;color:var(--muted);font-size:10px;letter-spacing:.16em;margin-top:3px}
.navlabel{color:#667c9f;font-size:10px;font-weight:850;letter-spacing:.16em;padding:0 12px;margin:6px 0}.nav{display:grid;gap:7px}.nav button{display:flex;align-items:center;gap:12px;text-align:left;background:transparent;color:#9eafce;border:1px solid transparent;padding:12px 13px}.nav button.active{background:linear-gradient(90deg,#28456c,#1c2b49);border-color:#3a577e;color:white;box-shadow:inset 3px 0 var(--cyan)}.nav .ico{width:22px;text-align:center;font-size:17px}.sidefoot{margin-top:auto;border:1px solid #2b3d5b;background:#131f35;border-radius:15px;padding:13px}.live-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green);margin-right:7px}
.main{min-width:0}.topbar{height:78px;border-bottom:1px solid #263957;background:#101a2dce;backdrop-filter:blur(16px);display:flex;align-items:center;justify-content:space-between;padding:0 clamp(18px,4vw,48px);position:sticky;top:0;z-index:5}.crumb{color:var(--muted);font-size:12px}.topright{display:flex;align-items:center;gap:12px}.avatar{width:34px;height:34px;border-radius:12px;background:linear-gradient(135deg,#4de1d2,#6c8cff);display:grid;place-items:center;color:#071426;font-weight:900}
.content{padding:30px clamp(18px,4vw,48px);max-width:1600px;margin:auto}.pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:24px}.eyebrow{font-size:10px;letter-spacing:.2em;color:var(--cyan);font-weight:900}.pagehead h1{font-size:clamp(26px,3vw,36px);margin:7px 0 5px;letter-spacing:-.04em}.sub{color:var(--muted);margin:0}.actions{display:flex;gap:9px;flex-wrap:wrap}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.stat{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:17px;background:linear-gradient(145deg,#172641,#111a2d);padding:19px;box-shadow:var(--shadow)}.stat:after{content:"";position:absolute;width:100px;height:100px;border-radius:50%;right:-30px;top:-35px;background:var(--glow,#4de1d2);filter:blur(50px);opacity:.2}.statlabel{color:#9eafce;font-size:12px}.statvalue{font-size:34px;font-weight:900;letter-spacing:-.04em;margin:8px 0 2px}.statfoot{font-size:11px;color:#7185a8}.stat:nth-child(2){--glow:#39d9a5}.stat:nth-child(3){--glow:#ff6b83}.stat:nth-child(4){--glow:#a78bfa}
.panel{background:linear-gradient(145deg,#15223a,#111a2d);border:1px solid var(--line);border-radius:18px;padding:19px;box-shadow:var(--shadow);min-width:0}.panelhead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:15px}.panelhead h2{margin:0;font-size:16px}.muted{color:var(--muted)}.layout2{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(280px,.85fr);gap:15px;margin-top:16px}
.runnerlist{display:grid;gap:12px}.runner{background:#0e192c;border:1px solid #2a3d5d;border-radius:15px;padding:16px}.runner.locked{border-color:#a63f5c;box-shadow:inset 3px 0 #ff6b83}.runnerhead{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}.runnername{font-size:16px;font-weight:850;overflow-wrap:anywhere}.badges{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}.badge{display:inline-flex;align-items:center;gap:6px;padding:5px 9px;border-radius:20px;font-size:10px;font-weight:850;letter-spacing:.04em;background:#263653;color:#c6d5f1}.badge.online{background:#123d3a;color:#7af0c8}.badge.offline{background:#492638;color:#ff9daf}.badge.locked{background:#592238;color:#ff9daf}.badge.revoked{background:#4b2430;color:#ff8da2}.runnerinfo{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:14px 0;color:#8fa3c5;font-size:11px}.runnerinfo span{overflow-wrap:anywhere}.runneractions{display:flex;flex-wrap:wrap;gap:7px;border-top:1px solid #263957;padding-top:13px}.runneractions button{font-size:11px;padding:9px 11px}.consolebar{display:flex;gap:7px;margin-top:10px}.consolebar input{flex:1}.liveconsole{margin-top:12px;border:1px solid #263957;border-radius:12px;background:#07101f;overflow:hidden}.liveconsolehead{padding:9px 12px;color:#7fe8d8;font-size:10px;font-weight:900;letter-spacing:.12em;border-bottom:1px solid #263957}.liveconsole pre{margin:0;padding:12px;max-height:210px;min-height:90px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;color:#b9c9e5;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
.toolbar{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:14px}.toolbar input{flex:1;min-width:190px}.toolbar select{min-width:140px}
.activity{display:grid;gap:0}.event{padding:12px 2px;border-bottom:1px solid #263957;display:flex;justify-content:space-between;gap:12px;font-size:12px}.event:last-child{border:0}.eventmain{min-width:0;overflow-wrap:anywhere}.eventtime{color:#7185a8;white-space:nowrap;font-size:10px}
.empty{border:1px dashed #3b5275;border-radius:14px;padding:28px;text-align:center;color:#8fa3c5}.notice{border:1px solid #684b35;background:#2c241d;color:#ffd69c;padding:13px 15px;border-radius:13px;font-size:12px;margin-bottom:16px}

 .ssh-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}.ssh-node{border:1px solid #2a3d5d;background:#0e192c;border-radius:14px;padding:15px}.ssh-node-head{display:flex;justify-content:space-between;align-items:center;gap:8px}.ssh-node-name{font-weight:850;overflow-wrap:anywhere}.ssh-node small{display:block;color:var(--muted);margin:7px 0 12px}.ssh-terminal{margin-top:18px;border:1px solid #2c5272;border-radius:15px;overflow:hidden;background:#050b15}.ssh-terminal-head{display:flex;justify-content:space-between;align-items:center;padding:11px 14px;background:#10223a;border-bottom:1px solid #294565;color:#7fe8d8;font-weight:850}.ssh-terminal pre{margin:0;padding:16px;min-height:300px;max-height:55vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;color:#b9f4d8;font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace}.ssh-terminal-input{display:flex;gap:8px;padding:10px;border-top:1px solid #294565}.ssh-terminal-input input{flex:1;font-family:ui-monospace,monospace}.ssh-terminal-input button{min-width:82px}
.dangerzone{border:1px solid #843c54;background:linear-gradient(120deg,#341d31,#241b2a);border-radius:16px;padding:18px;margin-top:18px}.dangerzone h3{margin:0 0 6px;color:#ff9bad}.dangerzone p{color:#c39baa;font-size:12px}
.reset-progress{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:30;width:min(520px,calc(100vw - 28px));padding:16px 18px;border:1px solid #3c6683;border-radius:16px;background:linear-gradient(145deg,#172b43,#101a2d);box-shadow:0 18px 55px #020617aa}.reset-progress-title{display:flex;justify-content:space-between;gap:12px;align-items:center;font-weight:850}.reset-progress-message{color:#a9bddb;font-size:12px;margin:8px 0 11px}.reset-progress-track{height:9px;border-radius:20px;background:#263957;overflow:hidden}.reset-progress-fill{height:100%;width:0%;border-radius:20px;background:linear-gradient(90deg,#4de1d2,#6c8cff);transition:width .25s ease}.reset-progress-percent{color:#7fe8d8;font-variant-numeric:tabular-nums;font-size:12px}
.hidden{display:none!important}.toast{position:fixed;right:22px;bottom:22px;z-index:20;background:#1a2a45;border:1px solid #4b6995;color:white;padding:13px 17px;border-radius:12px;box-shadow:var(--shadow);max-width:min(420px,90vw)}.toast.error{border-color:#ff6b83}.toast.good{border-color:#39d9a5}
footer{padding:22px;color:#607493;text-align:center;font-size:10px}
@media(max-width:1050px){.shell{grid-template-columns:78px minmax(0,1fr)}.side{padding:20px 10px}.brand{justify-content:center;padding:0}.brandtext,.navlabel,.navtxt,.sidefoot{display:none}.nav button{justify-content:center;padding:13px 8px}.nav .ico{font-size:19px}.layout2{grid-template-columns:1fr}}
@media(max-width:700px){.shell{display:block}.side{position:sticky;z-index:8;height:auto;width:100%;padding:9px 12px;display:flex;flex-direction:row;align-items:center;border-right:0;border-bottom:1px solid #263957}.brand{padding:0 5px}.brandmark{width:36px;height:36px}.navlabel,.brandtext,.sidefoot{display:none}.nav{display:flex;gap:3px;margin-left:auto}.nav button{padding:9px;font-size:0}.nav .ico{font-size:17px}.topbar{height:58px}.content{padding:20px 14px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.stat{padding:14px}.statvalue{font-size:28px}.pagehead{align-items:flex-start;flex-direction:column}.runnerinfo{grid-template-columns:1fr}.runnerhead{flex-direction:column}.event{flex-direction:column;gap:3px}}
</style></head><body>
<div class="shell">
<aside class="side"><div class="brand"><div class="brandmark">D</div><div class="brandtext"><strong>DASHBIRD</strong><small>UMN CONTROL PLANE</small></div></div>
<div><div class="navlabel">WORKSPACE</div><nav class="nav">
<button class="active" data-page="overview" onclick="showPage('overview')"><span class="ico">◈</span><span class="navtxt">Overview</span></button>
<button data-page="management" onclick="showPage('management')"><span class="ico">⌘</span><span class="navtxt">Management</span></button>
<button data-page="ssh" onclick="showPage('ssh')"><span class="ico">⌁</span><span class="navtxt">SSH Management</span></button>
<button data-page="activity" onclick="showPage('activity')"><span class="ico">◷</span><span class="navtxt">Activity log</span></button>
<button data-page="settings" onclick="showPage('settings')"><span class="ico">⚙</span><span class="navtxt">System</span></button>
</nav></div>
<div class="sidefoot"><div><span class="live-dot"></span><b>Admin Node</b></div><small class="muted">Private control plane</small><div class="muted" id="sideUpdated" style="font-size:10px;margin-top:8px">Waiting for registry…</div></div></aside>
<div class="main">
<header class="topbar"><div><div class="crumb">DASHBIRD / <b id="crumbPage">OVERVIEW</b></div><small class="muted">Central runner orchestration</small></div><div class="topright"><span class="badge online" id="connectionBadge">● CONNECTING</span><div class="avatar">M</div><form method="post" action="/dashboard/logout"><input type="hidden" name="csrf" value="{{csrf}}"><button class="ghost">Sign out</button></form></div></header>
<main class="content">
<section id="page-overview">
<div class="pagehead"><div><div class="eyebrow">SYSTEM OVERVIEW</div><h1>Control center</h1><p class="sub">A live view of your Minecraft Hosting runner fleet.</p></div><div class="actions"><button class="ghost" onclick="load(true)">↻ Refresh data</button><button onclick="showPage('management')">Open Management →</button></div></div>
<div class="stats">
<div class="stat"><div class="statlabel">REGISTERED RUNNERS</div><div class="statvalue" id="total">—</div><div class="statfoot">Identities in central registry</div></div>
<div class="stat"><div class="statlabel">RUNNERS CONNECTED</div><div class="statvalue" id="online">—</div><div class="statfoot">Admin heartbeat received recently</div></div>
<div class="stat"><div class="statlabel">RUNNERS DISCONNECTED</div><div class="statvalue" id="offline">—</div><div class="statfoot">Runner agent is not connected</div></div>
<div class="stat"><div class="statlabel">LOCKED</div><div class="statvalue" id="locked">—</div><div class="statfoot">Master policy · ACCESS DENIED</div></div>
</div>
<div class="layout2"><section class="panel"><div class="panelhead"><h2>Runner fleet</h2><button class="ghost" onclick="showPage('management')">Manage all</button></div><div id="overviewRunners" class="runnerlist"><div class="empty">Loading runner inventory…</div></div></section>
<section class="panel"><div class="panelhead"><h2>Recent activity</h2><button class="ghost" onclick="showPage('activity')">View all</button></div><div id="overviewActivity" class="activity"><div class="empty">Waiting for activity…</div></div></section></div>
</section>
<section id="page-management" class="hidden">
<div class="pagehead"><div><div class="eyebrow">FLEET OPERATIONS</div><h1>Management</h1><p class="sub">RESETTED instances stay in the registry as UNREGISTERED. STOP can end any leftover workflow; START becomes available after the old runner disconnects and a fresh registration can be accepted.</p></div><div class="actions"><button class="ghost" onclick="load(true)">↻ Refresh</button></div></div>
<div class="notice">🔒 Lock is a persistent Master policy. It stops Minecraft and denies future starts. The runner agent stays available to receive Unlock. If Admin is unreachable, the last local lock remains enforced.</div>
<div class="toolbar"><input id="runnerSearch" placeholder="Search runner, repository, address…" oninput="renderManagement()"><select id="runnerFilter" onchange="renderManagement()"><option value="all">All runners</option><option value="online">Online</option><option value="offline">Offline</option><option value="locked">Locked</option><option value="revoked">Revoked</option><option value="resetted">Resetted</option></select><select id="sortMode" onchange="renderManagement()"><option value="recent">Recently active</option><option value="name">Name A–Z</option><option value="locked">Locked first</option></select></div>
<div id="managementRunners" class="runnerlist"><div class="empty">Loading runner inventory…</div></div>
<div class="dangerzone"><h3>⚠ Master reset</h3><p>Preserve every registered instance, mark it RESETTED, clear stale commands and lock policies, and safely end active workflows. START remains available. Private Owner credentials and Git history are preserved.</p><button class="danger" onclick="resetAllRunners()">Reset all runner registrations + state</button></div>
</section>
<section id="page-ssh" class="hidden">
<div class="pagehead"><div><div class="eyebrow">SECURE REMOTE ACCESS</div><h1>SSH Management</h1><p class="sub">Tailscale-only root terminals. Hosting nodes are selectable only while their live heartbeat is online.</p></div><button class="ghost" onclick="load(true);renderSshManagement()">↻ Refresh nodes</button></div>
<div class="notice">⚠ ROOT ACCESS · Commands run with full administrator privileges on the selected runner. Sessions are private to this Admin login, expire after 15 minutes of inactivity, and are never exposed through a public SSH port.</div>
<div id="sshNodes" class="ssh-grid"><div class="empty">Loading Tailscale nodes…</div></div>
<div id="sshSessionTabs" class="actions" style="margin-top:16px"></div><div id="sshTerminal" class="ssh-terminal hidden"><div class="ssh-terminal-head"><span id="sshTerminalTitle">Connecting…</span><button class="danger" onclick="closeSshTerminal()">Close this session</button></div><pre id="sshTerminalOutput"></pre><div class="ssh-terminal-input"><input id="sshTerminalCommand" autocomplete="off" spellcheck="false" placeholder="root shell command (Enter to send)"><button onclick="sendSshCommand()">Send</button></div></div>
</section>
<section id="page-activity" class="hidden">
<div class="pagehead"><div><div class="eyebrow">AUDIT TRAIL</div><h1>Activity log</h1><p class="sub">Recent command delivery and execution results.</p></div><button class="ghost" onclick="load(true)">↻ Refresh</button></div>
<div class="panel"><div class="panelhead"><h2>Command queue</h2><span class="badge" id="queueCount">0 events</span></div><div class="toolbar"><input id="activitySearch" placeholder="Filter by runner or command…" oninput="renderActivity()"><select id="activityFilter" onchange="renderActivity()"><option value="all">All statuses</option><option value="queued">Queued</option><option value="delivered">Delivered</option><option value="completed">Completed</option><option value="failed">Failed</option></select></div><div id="activityList" class="activity"><div class="empty">No commands yet.</div></div></div>
</section>
<section id="page-settings" class="hidden">
<div class="pagehead"><div><div class="eyebrow">CONTROL PLANE</div><h1>System status</h1><p class="sub">Central registry and Admin node information.</p></div><button class="ghost" onclick="load(true)">↻ Refresh</button></div>
<div class="layout2"><section class="panel"><div class="panelhead"><h2>Registry health</h2><span class="badge online" id="healthBadge">CONNECTED</span></div><div class="runnerinfo"><span>Last registry update</span><b id="systemUpdated">—</b><span>Registered runners</span><b id="systemTotal">—</b><span>Registration epoch</span><b id="systemEpoch">—</b><span>Refresh interval</span><b>1 second</b></div></section>
<section class="panel"><div class="panelhead"><h2>Master controls</h2></div><p class="muted">Reset is intentionally separated from routine runner actions and requires an exact confirmation phrase.</p><button class="danger" onclick="resetAllRunners()">Reset all runner state</button></section></div>
</section>
</main><footer>DASHBIRD · UMN PRIVATE ADMIN · LIVE REGISTRY POLLING</footer></div></div><div id="toast" class="toast hidden"></div>
<div id="resetProgress" class="reset-progress hidden" role="status" aria-live="polite">
 <div class="reset-progress-title"><span>MASTER RESET · CENTRAL REGISTRY</span><span id="resetProgressPercent" class="reset-progress-percent">0%</span></div>
 <div id="resetProgressMessage" class="reset-progress-message">Preparing reset…</div>
 <div class="reset-progress-track"><div id="resetProgressFill" class="reset-progress-fill"></div></div>
</div>
<script>
const csrf={{csrf_json}};let snapshot={instances:[],commands:[],updated_at:null,total:0,online:0,registration_epoch:1};let currentPage='overview';let refreshHandle=null;let refreshInFlight=false;let liveLogCache={};let sshSessions={};let sshSessionId=null;let sshPollHandle=null;let sshPollBusy=false;
function showPage(name){currentPage=name;document.querySelectorAll('[id^="page-"]').forEach(x=>x.classList.toggle('hidden',x.id!=='page-'+name));document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===name));document.getElementById('crumbPage').textContent=name.toUpperCase();if(name==='management')renderManagement();if(name==='ssh')renderSshManagement();if(name==='activity')renderActivity();}
function toast(message,error=false){const el=document.getElementById('toast');el.textContent=message;el.className='toast '+(error?'error':'good');clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.classList.add('hidden'),4200);}
async function api(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body||{})});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('Request failed ('+r.status+')'));return d;}
async function readApi(response){let d={};try{d=await response.json()}catch(e){}if(!response.ok)throw new Error(d.error||('Request failed ('+response.status+')'));return d;}
function node(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;}
function renderRunner(x,compact=false){
 const card=node('article','runner'+(x.locked?' locked':'')+(x.resetted?' resetted':''));card.dataset.instanceId=x.instance_id||'';const head=node('div','runnerhead');const left=node('div','');left.append(node('div','runnername',x.instance_id||'Unknown runner'));const badges=node('div','badges');badges.dataset.role='runner-badges';badges.append(node('span','badge '+(x.resetted?'offline':(x.online?'online':'offline')),x.resetted?(x.runner_connected?'◌ RESETTED · RUNNER CONNECTED':'◌ RESETTED · RUNNER OFFLINE'):(x.online?'● ONLINE':'● OFFLINE')));badges.append(node('span','badge','MINECRAFT '+(x.minecraft_status||x.status||'UNKNOWN').toUpperCase()));if(x.resetted)badges.append(node('span','badge offline',x.runner_connected?'RESETTED · ONLY STOP AVAILABLE':'RESETTED · START / STOP AVAILABLE'));if(x.unregistered)badges.append(node('span','badge offline','UNREGISTERED · RE-REGISTRATION REQUIRED'));if(x.locked)badges.append(node('span','badge locked','🔒 LOCKED · ACCESS DENIED'));if(x.revoked)badges.append(node('span','badge revoked','REVOKED'));left.append(badges);head.append(left);const right=node('span','muted',x.resetted?(x.runner_connected?'STOP available · runner heartbeat live':'START / STOP available · runner offline'):(x.online?'Heartbeat live':'Waiting for runner'));head.append(right);card.append(head);
 const info=node('div','runnerinfo');[['Repository',x.repository],['Private DNS',x.dns_name],['Minecraft address',x.minecraft_address],['Software / version',(x.server_software||'—')+' · '+(x.minecraft_version||'—')],['Last heartbeat',x.last_seen||'Never'],['Policy version',String(x.policy_version||1)]].forEach(([k,v])=>info.append(node('span','',k),node('b','',v||'—')));card.append(info);
 if(!compact){const controls=node('div','runneractions');[['START','start','success'],['STATUS','status','ghost'],['RESTART','restart',''],['STOP','end_session','danger'],['Save world','save_all','ghost'],['Emergency stop','emergency','danger']].forEach(([label,action,cls])=>{const b=node('button',cls,x.resetted&&action!=='start'&&action!=='end_session'?'UNAVAILABLE':label);b.dataset.action=action;b.title=x.resetted&&action!=='start'&&action!=='end_session'?'UNAVAILABLE · Reset state':label;b.disabled=!!x.revoked||!!x.locked||(x.resetted&&action!=='start'&&action!=='end_session')||(action==='start'&&!x.resetted&&(x.status==='starting'||(x.online&&x.status==='online')))||(action==='end_session'&&!(x.resetted||x.online));b.onclick=()=>send(x.instance_id,action);controls.append(b);});
 const more=node('select','morecontrols');[['More commands…',''],['List players','list'],['TPS','tps'],['Help','help'],['Whitelist ON','whitelist_on'],['Whitelist OFF','whitelist_off'],['Clear weather','weather_clear'],['Rain','weather_rain'],['Thunder','weather_thunder'],['Set day','time_day'],['Set noon','time_noon'],['Set night','time_night'],['Midnight','time_midnight'],['Sunrise','time_sunrise'],['Sunset','time_sunset'],['Peaceful','difficulty_peaceful'],['Easy','difficulty_easy'],['Normal','difficulty_normal'],['Hard','difficulty_hard'],['Save ON','save_on'],['Save OFF','save_off'],['Keep inventory ON','keep_inventory_on'],['Keep inventory OFF','keep_inventory_off'],['Mob griefing ON','mob_griefing_on'],['Mob griefing OFF','mob_griefing_off'],['Daylight cycle ON','daylight_cycle_on'],['Daylight cycle OFF','daylight_cycle_off'],['Weather cycle ON','weather_cycle_on'],['Weather cycle OFF','weather_cycle_off'],['Fire tick ON','fire_tick_on'],['Fire tick OFF','fire_tick_off'],['Mob spawning ON','mob_spawning_on'],['Mob spawning OFF','mob_spawning_off'],['Insomnia ON','insomnia_on'],['Insomnia OFF','insomnia_off'],['Advancement announcements ON','announce_advancements_on'],['Advancement announcements OFF','announce_advancements_off'],['Command feedback ON','command_feedback_on'],['Command feedback OFF','command_feedback_off'],['Death messages ON','death_messages_on'],['Death messages OFF','death_messages_off'],['Set world spawn','set_world_spawn'],['Spawnpoint all','spawnpoint_all'],['Clear effects all','clear_effects_all'],['Unlock all recipes','recipe_unlock_all'],['Locate village','locate_village'],['Locate stronghold','locate_stronghold'],['Locate ancient city','locate_ancient_city'],['Locate trial chambers','locate_trial_chambers'],['Locate mansion','locate_mansion'],['Locate monument','locate_monument']].forEach(([label,value])=>{const o=node('option','',label);o.value=value;more.append(o);});const runMore=node('button','ghost',x.resetted?'UNAVAILABLE':'Run selected');more.disabled=!!x.revoked||!!x.locked||!!x.resetted;runMore.disabled=!!x.revoked||!!x.locked||!!x.resetted;more.title=x.resetted?'UNAVAILABLE · Reset state':'More commands';runMore.onclick=()=>{if(more.value)send(x.instance_id,more.value);};controls.append(more,runMore);
 const lock=node('button',x.locked?'success':'danger',x.resetted?'UNAVAILABLE':(x.locked?'Unlock runner':'Lock runner'));lock.disabled=!!x.revoked||!!x.resetted;lock.onclick=()=>setLock(x.instance_id,!x.locked);controls.append(lock);
 const reset=node('button','warn',x.resetted?'UNAVAILABLE':'Reset password');reset.disabled=!!x.revoked||!!x.resetted;reset.onclick=()=>resetPassword(x.instance_id);controls.append(reset);
 const share=node('button','success','Copy Tailscale share');share.disabled=!!x.revoked||!!x.resetted||!!x.unregistered;share.onclick=()=>copyTailscaleShare(x.instance_id);controls.append(share);
 const newShare=node('button','ghost','Regenerate share');newShare.disabled=!!x.revoked||!!x.resetted||!!x.unregistered;newShare.onclick=()=>regenerateTailscaleShare(x.instance_id);controls.append(newShare);
 const revoke=node('button','ghost',x.resetted?'UNAVAILABLE':'Revoke');revoke.disabled=!!x.revoked||!!x.resetted;revoke.onclick=()=>revokeInstance(x.instance_id);controls.append(revoke);card.append(controls);
 const consolebar=node('div','consolebar');const input=node('input');input.placeholder=x.resetted?'UNAVAILABLE · Reset state':'Minecraft console command…';input.disabled=!!x.resetted;input.setAttribute('aria-label','Minecraft console command');const consoleSendButton=node('button','',x.resetted?'UNAVAILABLE':'Send');consoleSendButton.disabled=!!x.revoked||!!x.locked||!!x.resetted;consoleSendButton.onclick=()=>{if(input.value.trim())sendCommand(x.instance_id,input.value.trim())};consolebar.append(input,consoleSendButton);card.append(consolebar);const live=node('section','liveconsole');const liveHead=node('div','liveconsolehead','● LIVE INSTANCE LOGS · HOSTING WORKFLOW');const archive=node('button','ghost',x.resetted?'UNAVAILABLE':'Full Actions log');archive.disabled=!!x.resetted;archive.onclick=()=>loadFullActionsLogs(x.instance_id);liveHead.append(archive);live.append(liveHead);const pre=node('pre','',liveLogCache[x.instance_id]?.text||'Waiting for this instance to connect and stream logs…');pre.id='live-log-'+x.instance_id;live.append(pre);card.append(live);}
 return card;
}
function renderManagement(){const root=document.getElementById('managementRunners');root.replaceChildren();let items=[...snapshot.instances];const q=(document.getElementById('runnerSearch')?.value||'').toLowerCase();const f=document.getElementById('runnerFilter')?.value||'all';const sort=document.getElementById('sortMode')?.value||'recent';items=items.filter(x=>{const hay=[x.instance_id,x.repository,x.dns_name,x.minecraft_address].join(' ').toLowerCase();return (!q||hay.includes(q))&&(f==='all'||(f==='online'&&x.online)||(f==='offline'&&!x.online&&!x.revoked)||(f==='locked'&&x.locked)||(f==='revoked'&&x.revoked)||(f==='resetted'&&x.resetted));});if(sort==='name')items.sort((a,b)=>(a.instance_id||'').localeCompare(b.instance_id||''));else if(sort==='locked')items.sort((a,b)=>Number(b.locked)-Number(a.locked));else items.sort((a,b)=>(b.last_seen||'').localeCompare(a.last_seen||''));if(!items.length){root.append(node('div','empty',snapshot.instances.length?'No runners match these filters.':'No registered runners yet.'));return;}items.forEach(x=>root.append(renderRunner(x)));refreshManagementStates();}

function refreshManagementStates(){
 const root=document.getElementById('managementRunners');if(!root)return;
 root.querySelectorAll('.runner[data-instance-id]').forEach(card=>{
  const x=snapshot.instances.find(item=>item.instance_id===card.dataset.instanceId);if(!x)return;
  card.classList.toggle('locked',!!x.locked);card.classList.toggle('resetted',!!x.resetted);
  const badges=card.querySelector('[data-role="runner-badges"]');
  if(badges){badges.replaceChildren();badges.append(node('span','badge '+(x.resetted?'offline':(x.online?'online':'offline')),x.resetted?(x.runner_connected?'◌ RESETTED · RUNNER CONNECTED':'◌ RESETTED · RUNNER OFFLINE'):(x.online?'● ONLINE':'● OFFLINE')));badges.append(node('span','badge','SERVER '+(x.resetted?'RESETTED':(x.status||'UNKNOWN')).toUpperCase()));if(x.resetted)badges.append(node('span','badge offline',x.runner_connected?'RESETTED · ONLY STOP AVAILABLE':'RESETTED · START / STOP AVAILABLE'));if(x.unregistered)badges.append(node('span','badge offline','UNREGISTERED · RE-REGISTRATION REQUIRED'));if(x.locked)badges.append(node('span','badge locked','🔒 LOCKED · ACCESS DENIED'));if(x.revoked)badges.append(node('span','badge revoked','REVOKED'));}
  const right=card.querySelector('.runnerhead .muted');if(right)right.textContent=x.resetted?(x.runner_connected?'STOP available · runner heartbeat live':'START / STOP available · runner offline'):(x.online?'Heartbeat live':'Waiting for runner');
  card.querySelectorAll('button[data-action]').forEach(b=>{const action=b.dataset.action,unavailable=x.resetted&&action!=='start'&&action!=='end_session';b.disabled=!!x.revoked||!!x.locked||unavailable||(action==='start'&&!x.resetted&&(x.status==='starting'||(x.online&&x.status==='online')))||(action==='start'&&x.resetted&&x.runner_connected)||(action==='end_session'&&!(x.resetted||x.online));const labels={start:'START',status:'STATUS',restart:'RESTART',end_session:'STOP',save_all:'Save world',emergency:'Emergency stop'};b.textContent=unavailable?'UNAVAILABLE':(labels[action]||b.textContent);b.title=unavailable?'UNAVAILABLE · Reset state':(labels[action]||'');});
  const more=card.querySelector('select.morecontrols');if(more){more.disabled=!!x.revoked||!!x.locked||!!x.resetted;if(x.resetted)more.options[0].textContent='UNAVAILABLE · Reset state';}
  const actionButtons=[...card.querySelectorAll('button')].filter(b=>!b.dataset.action);
  const runMore=actionButtons.find(b=>b.textContent==='Run selected'||b.dataset.kind==='more-run');if(runMore){runMore.dataset.kind='more-run';runMore.disabled=!!x.revoked||!!x.locked||!!x.resetted;runMore.textContent=x.resetted?'UNAVAILABLE':'Run selected';}
  const lock=actionButtons.find(b=>b.classList.contains('danger')||b.classList.contains('success'));if(lock){lock.disabled=!!x.revoked||!!x.resetted;if(x.resetted)lock.textContent='UNAVAILABLE';}
  const reset=actionButtons.find(b=>b.classList.contains('warn'));if(reset){reset.disabled=!!x.revoked||!!x.resetted;if(x.resetted)reset.textContent='UNAVAILABLE';}
  const revoke=actionButtons.find(b=>b.textContent==='Revoke'||(x.resetted&&b.textContent==='UNAVAILABLE'&&b.classList.contains('ghost')&&!b.dataset.kind));if(revoke){revoke.disabled=!!x.revoked||!!x.resetted;if(x.resetted)revoke.textContent='UNAVAILABLE';}
  const input=card.querySelector('.consolebar input');if(input){input.disabled=!!x.resetted;input.placeholder=x.resetted?'UNAVAILABLE · Reset state':'Minecraft console command…';}
  const send=card.querySelector('.consolebar button');if(send){send.disabled=!!x.revoked||!!x.locked||!!x.resetted;send.textContent=x.resetted?'UNAVAILABLE':'Send';}
  const archive=card.querySelector('.liveconsolehead button');if(archive){archive.disabled=!!x.resetted;archive.textContent=x.resetted?'UNAVAILABLE':'Full Actions log';}
 });
}


function renderSshManagement(){
 const root=document.getElementById('sshNodes');if(!root)return;root.replaceChildren();
 const addNode=(id,name,online,detail,isAdmin=false)=>{const card=node('article','ssh-node');const head=node('div','ssh-node-head');head.append(node('div','ssh-node-name',name),node('span','badge '+(online?'online':'offline'),online?'● ONLINE':'● OFFLINE'));card.append(head,node('small','',detail));const button=node('button',online?'success':'ghost',isAdmin?'Open Admin root terminal':'Connect as root');button.disabled=!online;button.onclick=()=>connectSsh(id,name);card.append(button);root.append(card);};
 addNode('admin-node','UMN Admin Node',true,'Local Admin runner · sudo root shell',true);
 const instances=[...snapshot.instances].sort((a,b)=>(a.instance_id||'').localeCompare(b.instance_id||''));
 if(!instances.length)root.append(node('div','empty','No Minecraft Hosting instances are registered.'));
 for(const x of instances){const online=!!x.online&&!x.revoked&&!x.resetted&&!x.unregistered;addNode(x.instance_id,x.instance_id,online,online?'Live Admin heartbeat · Tailscale peer will be verified before connecting':(x.revoked?'Access revoked':(x.resetted?'Reset / re-registration required':'Runner offline · connection disabled')));}
}
function cleanSshOutput(value){
 return String(value)
  .replace(/\\x1b\\][\\s\\S]*?(?:\\x07|\\x1b\\\\)/g,'')
  .replace(/\\x1b[P^_][\\s\\S]*?\\x1b\\\\/g,'')
  .replace(/\\x1b\\[[0-?]*[ -/]*[@-~]/g,'')
  .replace(/\\x1b[@-_]/g,'')
  .replace(/\\r/g,'')
  .replace(/[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]/g,'');
}
function renderSshSessionTabs(){const root=document.getElementById('sshSessionTabs');if(!root)return;root.replaceChildren();Object.entries(sshSessions).forEach(([id,s])=>{const b=node('button',id===sshSessionId?'success':'ghost',s.label+(s.alive?' · LIVE':' · ENDED'));b.onclick=()=>selectSshSession(id);root.append(b);});}
function selectSshSession(id){if(!sshSessions[id])return;sshSessionId=id;const s=sshSessions[id];document.getElementById('sshTerminal').classList.remove('hidden');document.getElementById('sshTerminalTitle').textContent=(s.alive?'CONNECTED':'SESSION ENDED')+' · '+s.label+' · ROOT';document.getElementById('sshTerminalOutput').textContent=s.output||'';document.getElementById('sshTerminalCommand').disabled=!s.alive;renderSshSessionTabs();const out=document.getElementById('sshTerminalOutput');out.scrollTop=out.scrollHeight;}
function appendSshOutput(value){const s=sshSessions[sshSessionId];if(!s)return;s.output+=cleanSshOutput(value);if(s.output.length>500000)s.output=s.output.slice(-500000);const out=document.getElementById('sshTerminalOutput');if(out){out.textContent=s.output;out.scrollTop=out.scrollHeight;}}
async function connectSsh(targetId,label){
 const terminal=document.getElementById('sshTerminal');terminal.classList.remove('hidden');
 const output=document.getElementById('sshTerminalOutput');
 const isAdmin=targetId==='admin-node';
 output.textContent='[UMN] '+(isAdmin?'Checking local Admin runner…':'Establishing encrypted Tailscale SSH connection…')+'\\n[UMN] Verifying target identity and online status…\\n';
 document.getElementById('sshTerminalTitle').textContent='CONNECTING · '+label+' · ROOT';
 document.getElementById('sshTerminalCommand').disabled=true;
 try{
  const result=await api('/dashboard/ssh/connect',{target_id:targetId});
  sshSessionId=result.session_id;
  sshSessions[sshSessionId]={label,targetId,output:'[OK] '+(isAdmin?'Admin runner verified.':'Encrypted Tailscale SSH connection established.')+'\\n[OK] Target identity verified.\\n[OK] Root shell started. Linux terminal output follows.\\n\\n',alive:true};
  selectSshSession(sshSessionId);
  document.getElementById('sshTerminalCommand').focus();
  if(!sshPollHandle)sshPollHandle=setInterval(pollSshOutput,300);
  await pollSshOutput();
 }catch(e){
  output.textContent+='[FAILED] '+(e.message||'SSH connection could not be established.')+'\\n';
  document.getElementById('sshTerminalTitle').textContent='CONNECTION FAILED · '+label;
  document.getElementById('sshTerminalCommand').disabled=true;
 }
}
async function pollSshOutput(){
 if(sshPollBusy)return;sshPollBusy=true;
 try{
  for(const id of Object.keys(sshSessions)){
   const s=sshSessions[id];if(!s.alive)continue;
   try{const r=await fetch('/dashboard/ssh/session/'+encodeURIComponent(id)+'/output',{cache:'no-store'});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||'SSH session unavailable');
    if(d.output){const bytes=Uint8Array.from(atob(d.output),ch=>ch.charCodeAt(0));s.output+=cleanSshOutput(new TextDecoder().decode(bytes));if(s.output.length>500000)s.output=s.output.slice(-500000);}
    if(!d.alive)s.alive=false;
   }catch(e){s.alive=false;s.output+='\\n[SESSION DISCONNECTED]\\n';}
  }
  if(sshSessionId&&sshSessions[sshSessionId]){const s=sshSessions[sshSessionId];const out=document.getElementById('sshTerminalOutput');if(out){const wasAtBottom=(out.scrollHeight-out.scrollTop-out.clientHeight)<32;const previousTop=out.scrollTop;const previousHeight=out.scrollHeight;const nextText=s.output;if(out.textContent!==nextText){out.textContent=nextText;if(wasAtBottom)out.scrollTop=out.scrollHeight;else out.scrollTop=Math.max(0,previousTop+(out.scrollHeight-previousHeight));}}document.getElementById('sshTerminalCommand').disabled=!s.alive;document.getElementById('sshTerminalTitle').textContent=(s.alive?'CONNECTED':'SESSION ENDED')+' · '+s.label+' · ROOT';}
  renderSshSessionTabs();
  if(!Object.values(sshSessions).some(s=>s.alive)&&sshPollHandle){clearInterval(sshPollHandle);sshPollHandle=null;}
 }finally{sshPollBusy=false;}
}
async function sendSshCommand(){
 if(!sshSessionId||!sshSessions[sshSessionId]?.alive)return;
 const input=document.getElementById('sshTerminalCommand');const value=input.value;if(!value)return;input.value='';
 try{await api('/dashboard/ssh/session/'+encodeURIComponent(sshSessionId)+'/input',{data:value+'\\n'});}catch(e){toast('SSH input failed: '+e.message,true);}
}
async function closeSshTerminal(hide=true){
 const id=sshSessionId;if(!id)return;
 try{await api('/dashboard/ssh/session/'+encodeURIComponent(id)+'/close',{});}catch(e){}
 delete sshSessions[id];sshSessionId=null;
 const next=Object.keys(sshSessions).pop();if(next){selectSshSession(next);}else{if(sshPollHandle)clearInterval(sshPollHandle);sshPollHandle=null;document.getElementById('sshTerminal').classList.add('hidden');renderSshSessionTabs();}
}
document.addEventListener('keydown',event=>{const input=document.getElementById('sshTerminalCommand');if(!input||document.activeElement!==input)return;if(event.key==='Enter'){event.preventDefault();sendSshCommand();}else if(event.ctrlKey&&event.key.toLowerCase()==='c'&&!input.value){event.preventDefault();if(sshSessionId)api('/dashboard/ssh/session/'+encodeURIComponent(sshSessionId)+'/input',{data:'\\u0003'}).catch(()=>{});}});

function renderActivity(){const root=document.getElementById('activityList');root.replaceChildren();const q=(document.getElementById('activitySearch')?.value||'').toLowerCase();const f=document.getElementById('activityFilter')?.value||'all';const items=snapshot.commands.filter(x=>(f==='all'||x.status===f)&&(!q||[x.instance_id,x.command,x.result,x.status].join(' ').toLowerCase().includes(q))).slice().reverse();document.getElementById('queueCount').textContent=items.length+' events';if(!items.length){root.append(node('div','empty','No matching command activity.'));return;}items.forEach(x=>{const row=node('div','event');const main=node('div','eventmain');main.append(node('b','',String(x.command||'COMMAND').toUpperCase()+' · '+(x.instance_id||'unknown')));main.append(node('div','muted',(x.result||x.reason||'Command '+(x.status||'queued'))));const right=node('div','eventtime',(x.created_at||'')+' · '+(x.status||'queued').toUpperCase());row.append(main,right);root.append(row);});}
function renderOverview(){document.getElementById('total').textContent=snapshot.total;document.getElementById('online').textContent=snapshot.connected;document.getElementById('offline').textContent=snapshot.total-snapshot.connected;document.getElementById('locked').textContent=snapshot.instances.filter(x=>x.locked).length;document.getElementById('sideUpdated').textContent='Updated '+(snapshot.updated_at||'—');document.getElementById('systemUpdated').textContent=snapshot.updated_at||'—';document.getElementById('systemTotal').textContent=snapshot.total;document.getElementById('systemEpoch').textContent=snapshot.registration_epoch||1;const a=document.getElementById('overviewRunners');a.replaceChildren();if(!snapshot.instances.length)a.append(node('div','empty','No runners registered yet.'));snapshot.instances.slice().sort((x,y)=>Number(y.locked)-Number(x.locked)).slice(0,4).forEach(x=>a.append(renderRunner(x,true)));const c=document.getElementById('overviewActivity');c.replaceChildren();if(!snapshot.commands.length)c.append(node('div','empty','No command activity yet.'));snapshot.commands.slice().reverse().slice(0,6).forEach(x=>{const row=node('div','event');row.append(node('div','eventmain',(x.instance_id||'runner')+' · '+(x.command||'command')+' · '+(x.status||'queued')),node('div','eventtime',x.created_at||''));c.append(row);});}
async function refreshLiveLogs(){if(currentPage!=='management')return;for(const x of snapshot.instances){const id=x.instance_id;if(!id)continue;const state=liveLogCache[id]||(liveLogCache[id]={seq:0,text:'',run_id:''});try{let r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'?after='+state.seq,{cache:'no-store'});if(!r.ok)continue;let d=await r.json();if(state.run_id&&state.run_id!==d.run_id){state.seq=0;state.text='';state.archive=false;r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'?after=0',{cache:'no-store'});if(!r.ok)continue;d=await r.json();}state.run_id=d.run_id||'';for(const event of (d.events||[])){state.seq=Math.max(state.seq,Number(event.seq)||0);state.text+='\\n['+(event.time||'')+'] ['+(event.source||'runner')+'] '+(event.text||'');}const textLimit=state.archive?10000000:8000000;if(state.text.length>textLimit)state.text=state.text.slice(-textLimit);const pre=document.getElementById('live-log-'+id);if(pre&&d.events&&d.events.length){const atBottom=pre.scrollHeight-pre.scrollTop-pre.clientHeight<45;pre.textContent=state.text.trimStart();if(atBottom)pre.scrollTop=pre.scrollHeight;}}catch(e){}}}
async function loadFullActionsLogs(id){try{const r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'/github',{cache:'no-store'});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('GitHub log download failed ('+r.status+')'));const state=liveLogCache[id]||(liveLogCache[id]={seq:0,text:''});state.archive=true;state.run_id=d.run_id||state.run_id;state.text+='\\n\\n===== COMPLETE GITHUB ACTIONS LOG ARCHIVE · RUN '+d.run_id+' =====\\n'+(d.text||'(No job logs returned.)');if(state.text.length>10000000)state.text=state.text.slice(-10000000);const pre=document.getElementById('live-log-'+id);if(pre){pre.textContent=state.text;pre.scrollTop=pre.scrollHeight;}toast('Complete GitHub Actions logs loaded · '+id);}catch(e){toast(e.message,true);}}
async function load(manual=false){if(refreshInFlight)return;refreshInFlight=true;try{const r=await fetch('/dashboard/data',{cache:'no-store'});if(!r.ok)throw new Error('Dashboard session expired or registry unavailable');const d=await r.json();snapshot=d;renderOverview();if(manual&&currentPage==='management')renderManagement();if(manual&&currentPage==='activity')renderActivity();if(currentPage==='management')refreshManagementStates();if(currentPage==='ssh')renderSshManagement();await refreshLiveLogs();document.getElementById('connectionBadge').textContent='● LIVE';document.getElementById('connectionBadge').className='badge online';document.getElementById('healthBadge').textContent='CONNECTED';if(manual)toast('Registry refreshed.');}catch(e){document.getElementById('connectionBadge').textContent='● DISCONNECTED';document.getElementById('connectionBadge').className='badge offline';document.getElementById('healthBadge').textContent='UNAVAILABLE';if(manual)toast(e.message,true);}finally{refreshInFlight=false;}}
async function setLock(id,locked){if(!confirm((locked?'Lock ':'Unlock ')+id+'? '+(locked?'Minecraft will stop and future starts will be denied.':'Master policy will permit future starts.')))return;try{await api('/dashboard/'+(locked?'lock':'unlock'),{instance_id:id});toast(locked?'ACCESS DENIED policy enabled for '+id:'Runner unlocked: '+id);await load(true);}catch(e){toast(e.message,true);}}
async function waitForRunnerStart(id,previousSeen,workflowUrl){const deadline=Date.now()+360000;let runnerConnected=false;let lastState='not registered';while(Date.now()<deadline){await new Promise(resolve=>setTimeout(resolve,3000));const response=await fetch('/dashboard/data',{cache:'no-store'});if(!response.ok)throw new Error('GitHub accepted START, but DASHBIRD lost its registry connection while waiting for the runner.');const data=await response.json();const item=(data.instances||[]).find(x=>x.instance_id===id);if(!item)continue;if(item.revoked||item.locked)throw new Error('GitHub accepted START, but Admin policy blocked the runner: '+(item.lock_reason||'ACCESS DENIED'));if(item.online&&item.last_seen&&item.last_seen!==previousSeen){runnerConnected=true;lastState=item.status||'unknown';if(lastState==='online')return {item,ready:true};}}if(runnerConnected)throw new Error('The runner connected, but Minecraft did not report READY within 6 minutes (last state: '+lastState+'). Check the live console and workflow logs: '+(workflowUrl||'GitHub Actions'));throw new Error('GitHub accepted START, but the runner never checked in within 6 minutes. Check the workflow logs: '+(workflowUrl||'GitHub Actions'));}
async function send(id,action){const promptText=action==='start'?'START · '+id+'? DASHBIRD will launch this instance workflow and wait for its runner to check in.':action==='end_session'?'STOP · '+id+'? Minecraft will shut down gracefully and its GitHub Actions session will end.':action.toUpperCase()+' · '+id+'?';if(!confirm(promptText))return;try{const previousSeen=(snapshot.instances.find(x=>x.instance_id===id)||{}).last_seen||'';const d=await api('/dashboard/command',{instance_id:id,command:action});if(action==='start'&&d.dispatched){toast(d.already_active?'✓ Reusing the existing Hosting workflow · START command queued':(d.persistence_warning?'✓ GitHub accepted START · registry metadata will reconcile on the next heartbeat':'✓ GitHub accepted START · waiting for the instance runner…'));const result=await waitForRunnerStart(id,previousSeen,d.workflow_url);if(result.ready)toast('✓ START CONFIRMED · runner connected and Minecraft process is online · '+id);else toast('✓ RUNNER CONNECTED · workflow is active, but Minecraft is not yet reported online · '+id);}else{toast(d.dispatched?(action==='end_session'?'GitHub Actions STOP confirmed · '+id:'GitHub Actions command accepted · '+id):'Command queued · '+(d.command?.command_id||action));}await load(true);}catch(e){toast('START/COMMAND FAILED: '+e.message,true);}}
async function sendCommand(id,command){try{const d=await api('/dashboard/command',{instance_id:id,command:'console',console_command:command});toast('Console command queued · '+d.command.command_id);await load(true);}catch(e){toast(e.message,true);}}
async function copyTailscaleShare(id){try{const d=await readApi(await fetch('/dashboard/share/'+encodeURIComponent(id),{cache:'no-store'}));try{await navigator.clipboard.writeText(d.invite_url);}catch(e){}prompt('Official Tailscale invitation for '+id+':',d.invite_url);toast('Official Tailscale share link retrieved.');}catch(e){toast(e.message,true);}}
async function regenerateTailscaleShare(id){if(!confirm('Revoke the current invitation/share for '+id+' and create a new single-use Tailscale invitation?'))return;try{const d=await api('/dashboard/share',{instance_id:id});try{await navigator.clipboard.writeText(d.invite_url);}catch(e){}prompt('New official Tailscale invitation for '+id+':',d.invite_url);toast('New Tailscale share created; previous share revoked.');await load(true);}catch(e){toast('TAILSCALE SHARE FAILED: '+e.message,true);}}
async function revokeInstance(id){if(!confirm('Revoke '+id+'? This permanently blocks its current registration.'))return;try{await api('/dashboard/revoke',{instance_id:id});toast('Runner revoked.');await load(true);}catch(e){toast(e.message,true);}}
async function resetPassword(id){if(!confirm('Create a one-time Owner password reset link for '+id+'? Any older reset link for this runner will stop working.'))return;try{const d=await api('/dashboard/reset-password',{instance_id:id});const link=d.reset_url;try{await navigator.clipboard.writeText(link);}catch(e){}prompt('One-time reset link for '+id+' (also copied when clipboard access is available):',link);toast('Reset link created · expires in 30 minutes.');}catch(e){toast(e.message,true);}}
function showResetProgress(percent,message){const panel=document.getElementById('resetProgress');const fill=document.getElementById('resetProgressFill');const label=document.getElementById('resetProgressPercent');const detail=document.getElementById('resetProgressMessage');panel.classList.remove('hidden');const value=Math.max(0,Math.min(100,Number(percent)||0));fill.style.width=value+'%';label.textContent=value+'%';detail.textContent=message||'Working…';}
function hideResetProgress(){document.getElementById('resetProgress').classList.add('hidden');document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=false);}
async function resetAllRunners(){if(window.resetAllInProgress)return;const phrase=prompt('This marks every registered instance RESETTED, clears stale commands and lock policies, and safely ends active workflows. START remains available. Type RESET ALL RUNNERS to confirm.');if(phrase!=='RESET ALL RUNNERS')return;window.resetAllInProgress=true;document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=true);showResetProgress(2,'Starting the master reset…');try{const started=await api('/dashboard/reset-runners',{confirmation:phrase});if(!started.job_id)throw new Error('Admin did not return a reset job ID.');let result=null;while(true){await new Promise(resolve=>setTimeout(resolve,450));const response=await fetch('/dashboard/reset-runners/status/'+encodeURIComponent(started.job_id),{cache:'no-store'});let state={};try{state=await response.json()}catch(e){}if(!response.ok)throw new Error(state.error||('Reset status unavailable ('+response.status+').'));showResetProgress(state.progress,state.message);if(state.status==='completed'){result=state;break;}if(state.status==='failed')throw new Error(state.error||'The master reset failed.');}showResetProgress(100,'Instances preserved as RESETTED; active workflows safely closed.');await new Promise(resolve=>setTimeout(resolve,450));hideResetProgress();await load(true);toast('✓ RESET ALL COMPLETED · '+(result.resetted_runners||0)+' instances preserved as RESETTED · '+(result.shutdown_requested||0)+' safe shutdowns acknowledged · epoch '+result.registration_epoch);}catch(e){hideResetProgress();toast('RESET ALL FAILED: '+e.message,true);}finally{window.resetAllInProgress=false;document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=false);}}
load();refreshHandle=setInterval(()=>load(false),1000);
</script></body></html>"""


@app.get("/dashboard")
def dashboard():
    if not _dashboard_password:
        return "Dashboard password is not configured for this run.", 503
    if not dashboard_authenticated():
        return DASHBOARD_LOGIN.replace("{error}", "")
    csrf = session.setdefault("umn_dashboard_csrf", secrets.token_urlsafe(24))
    page = DASHBOARD_PAGE.replace("{{csrf}}", csrf).replace("{{csrf_json}}", json.dumps(csrf))
    return page


@app.post("/dashboard/login")
def dashboard_login():
    if not _dashboard_password:
        abort(503)
    supplied = request.form.get("password", "")
    if not hmac.compare_digest(supplied, _dashboard_password):
        return DASHBOARD_LOGIN.replace("{error}", '<p class="error">Invalid password.</p>'), 401
    session.clear()
    session["umn_dashboard_authenticated"] = True
    session["umn_dashboard_csrf"] = secrets.token_urlsafe(24)
    return redirect("/dashboard", code=303)


@app.post("/dashboard/logout")
def dashboard_logout():
    if not dashboard_authenticated() or not dashboard_csrf_ok(request.form):
        abort(403)
    session.clear()
    return redirect("/dashboard", code=303)


@app.get("/dashboard/data")
def dashboard_data():
    if not dashboard_authenticated():
        abort(401)
    registry = load_registry()
    now = datetime.now(timezone.utc)
    items = list(registry.get("instances", {}).values())
    for item in items:
        item["resetted"] = bool(item.get("resetted"))
        item["unregistered"] = bool(item.get("unregistered", item["resetted"]))
        item["locked"] = bool(item.get("locked"))
        try:
            last = datetime.fromisoformat(str(item.get("last_seen", "")).replace("Z", "+00:00"))
            item["heartbeat_recent"] = (now-last).total_seconds() <= 30
            item["runner_connected"] = not item.get("revoked") and item["heartbeat_recent"]
            # "online" means the Hosting workflow agent is connected. The
            # RESETTED registration flag is reported separately and must not
            # make a live runner appear offline in the dashboard/filter.
            item["online"] = item["runner_connected"]
            item["registration_active"] = not item["resetted"] and not item["unregistered"]
            item["minecraft_status"] = str(item.get("minecraft_status") or item.get("status") or "unknown")
        except Exception:
            item["heartbeat_recent"] = False
            item["runner_connected"] = False
            item["online"] = False
    commands = load_commands().get("commands", [])[-25:]
    return jsonify(ok=True, total=len(items),
                   online=sum(1 for x in items if x["online"]),
                   connected=sum(1 for x in items if x["runner_connected"]),
                   updated_at=registry.get("updated_at"),
                   registration_epoch=int(registry.get("registration_epoch", 1)),
                   instances=items, commands=commands)



@app.post("/dashboard/ssh/connect")
def dashboard_ssh_connect():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    target_id = str(payload.get("target_id", "")).strip()
    if target_id == "admin-node":
        try:
            result = subprocess.run(["tailscale", "status", "--json"], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=8, check=True)
            state = json.loads(result.stdout)
            if str(state.get("BackendState", "")).lower() != "running" or not state.get("Self", {}).get("ID"):
                return jsonify(ok=False, error="The Admin Tailscale node is not online."), 409
        except Exception as exc:
            return jsonify(ok=False, error=f"Unable to verify Admin Tailscale state: {type(exc).__name__}."), 503
        command = ["sudo", "-n", "-i"] if os.geteuid() != 0 else ["/bin/bash", "-l"]
        label = "UMN Admin Node"
    else:
        if not INSTANCE_ID_RE.fullmatch(target_id):
            return jsonify(ok=False, error="Invalid SSH target."), 400
        instance = load_registry().get("instances", {}).get(target_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            return jsonify(ok=False, error="Only an active, registered Hosting instance can be selected."), 409
        try:
            last_seen = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - last_seen).total_seconds() > 30:
                return jsonify(ok=False, error="This Hosting runner is offline; SSH selection is disabled."), 409
        except Exception:
            return jsonify(ok=False, error="This Hosting runner has no valid recent heartbeat."), 409
        if not tailscale_peer_is_online(instance):
            return jsonify(ok=False, error="The exact registered Tailscale device is not online. SSH was not attempted."), 409
        command = ["tailscale", "ssh", f"root@{target_id}"]
        label = target_id

    cleanup_ssh_sessions()
    owner = session.get("umn_dashboard_csrf", "")
    master_fd, slave_fd = pty.openpty()
    try:
        environment = os.environ.copy()
        environment["TERM"] = "xterm-256color"
        environment["LANG"] = environment.get("LANG", "C.UTF-8")
        process = subprocess.Popen(command, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                                   cwd=str(ROOT), env=environment, close_fds=True,
                                   start_new_session=True)
    except Exception as exc:
        os.close(master_fd)
        return jsonify(ok=False, error=f"Unable to start root SSH terminal: {type(exc).__name__}: {str(exc)[:240]}"), 503
    finally:
        try:
            os.close(slave_fd)
        except OSError:
            pass
    session_id = secrets.token_urlsafe(24)
    with SSH_SESSIONS_LOCK:
        SSH_SESSIONS[session_id] = {"process": process, "master_fd": master_fd, "owner": owner,
                                    "target_id": target_id, "label": label,
                                    "created_at": utc_now(), "last_activity": time.time()}
    app.logger.warning("Privileged SSH terminal opened by dashboard session for target %s (pid=%s).", target_id, process.pid)
    return jsonify(ok=True, session_id=session_id)


@app.get("/dashboard/ssh/session/<session_id>/output")
def dashboard_ssh_output(session_id):
    if not dashboard_authenticated():
        abort(401)
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
        # Polling output must not extend the idle lease; only actual input does.
        fd, process = state["master_fd"], state["process"]
    chunks = []
    try:
        while select.select([fd], [], [], 0)[0]:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) >= 262144:
                break
    except (OSError, ValueError):
        pass
    return jsonify(ok=True, output=base64.b64encode(b"".join(chunks)).decode("ascii"),
                   alive=process.poll() is None)


@app.post("/dashboard/ssh/session/<session_id>/input")
def dashboard_ssh_input(session_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    data = payload.get("data", "")
    if not isinstance(data, str) or not data or len(data.encode("utf-8")) > 8192:
        return jsonify(ok=False, error="SSH input must contain 1–8192 UTF-8 bytes."), 400
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
        state["last_activity"] = time.time()
        fd, process = state["master_fd"], state["process"]
    if process.poll() is not None:
        return jsonify(ok=False, error="SSH process has already exited."), 409
    try:
        os.write(fd, data.encode("utf-8"))
    except OSError:
        return jsonify(ok=False, error="SSH terminal input pipe is closed."), 409
    return jsonify(ok=True)


@app.post("/dashboard/ssh/session/<session_id>/close")
def dashboard_ssh_close(session_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
    close_ssh_session(session_id)
    app.logger.warning("Privileged SSH terminal closed for target %s.", state.get("target_id", "unknown"))
    return jsonify(ok=True)


@app.get("/dashboard/logs/<instance_id>/github")
def dashboard_github_logs(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    record = load_registry().get("instances", {}).get(instance_id)
    if not record or record.get("revoked"):
        return jsonify(ok=False, error="Instance is not available."), 404
    repository = str(record.get("repository", ""))
    run_id = str(record.get("run_id", ""))
    if not REPOSITORY_RE.fullmatch(repository) or not run_id.isdigit():
        return jsonify(ok=False, error="No valid GitHub Actions run is registered for this instance."), 409
    try:
        token = github_installation_token(repository)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        run_response = requests.get(
            f"https://api.github.com/repos/{repository}/actions/runs/{run_id}",
            headers=headers, timeout=20
        )
        if run_response.status_code != 200:
            return jsonify(ok=False, error=f"GitHub could not read workflow run {run_id} (HTTP {run_response.status_code})."), 502
        run_data = run_response.json()
        if str(run_data.get("status", "")).lower() != "completed":
            return jsonify(ok=False, error="GitHub exposes the complete job log archive after the workflow run has completed. The live instance log stream remains available above."), 409
        jobs_response = requests.get(
            f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/jobs",
            headers=headers, timeout=20
        )
        if jobs_response.status_code != 200:
            return jsonify(ok=False, error=f"GitHub could not list workflow jobs (HTTP {jobs_response.status_code})."), 502
        sections = []
        for job in jobs_response.json().get("jobs", []):
            job_id = int(job.get("id", 0))
            if not job_id:
                continue
            log_response = requests.get(
                f"https://api.github.com/repos/{repository}/actions/jobs/{job_id}/logs",
                headers=headers, timeout=45, allow_redirects=True
            )
            if log_response.status_code == 200:
                sections.append(f"===== JOB: {job.get('name', job_id)} ({job.get('conclusion', job.get('status', 'unknown'))}) =====\\n{log_response.text}")
            else:
                sections.append(f"===== JOB: {job.get('name', job_id)} =====\\nLog download unavailable (HTTP {log_response.status_code}).")
        full_text = "\\n\\n".join(sections)
        if len(full_text) > 1500000:
            full_text = "[Earlier log content trimmed to fit the dashboard response.]\\n" + full_text[-1500000:]
        return jsonify(ok=True, run_id=run_id, status=run_data.get("conclusion", "completed"), text=full_text)
    except Exception as exc:
        app.logger.exception("Unable to download completed GitHub Actions logs for %s", instance_id)
        return jsonify(ok=False, error=f"GitHub Actions log download failed: {type(exc).__name__}: {str(exc)[:300]}"), 502


@app.get("/dashboard/logs/<instance_id>")
def dashboard_live_logs(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        after = max(0, int(request.args.get("after", "0")))
    except ValueError:
        after = 0
    with LIVE_LOGS_LOCK:
        state = LIVE_LOGS.get(instance_id, {"run_id": "", "seq": 0, "events": []})
        events = [event for event in state.get("events", []) if int(event.get("seq", 0)) > after]
        return jsonify(ok=True, run_id=state.get("run_id", ""), latest_seq=state.get("seq", 0), events=events)


def password_reset_html(token, entry, error_text=""):
    runner_id = html.escape(str(entry.get("instance_id", "")))
    owner_login = html.escape(str(entry.get("owner_login", "runner owner")))
    escaped_token = html.escape(token, quote=True)
    error_html = f'<p class="error">{html.escape(error_text)}</p>' if error_text else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">
<title>UMN · Reset Owner password</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:radial-gradient(ellipse at 70% 0,#263d75,transparent 45%),#0b1020;color:#edf3ff;font:15px system-ui}}
.card{{width:min(520px,96vw);padding:30px;border:1px solid #344968;border-radius:22px;background:linear-gradient(145deg,#182641,#111a2d);box-shadow:0 24px 80px #02061799}}
.mark{{width:48px;height:48px;border-radius:15px;background:linear-gradient(135deg,#4de1d2,#6c8cff,#a78bfa);display:grid;place-items:center;color:#071426;font-size:23px;font-weight:950;margin-bottom:18px}}
h1{{margin:0 0 8px;font-size:26px}}p{{color:#9eafce;line-height:1.5}}.identity{{padding:14px;border:1px solid #344968;border-radius:12px;background:#0b1427;margin:18px 0}}.identity b{{display:block;color:#fff;margin-top:5px;overflow-wrap:anywhere}}
label{{display:block;color:#b9c9e5;font-size:12px;font-weight:750;margin:14px 0 7px}}input[type=text],input[type=password]{{width:100%;padding:12px;border-radius:10px;background:#0b1427;color:white;border:1px solid #344968;font:inherit}}
.check{{display:flex;gap:10px;align-items:flex-start;margin:16px 0;color:#b9c9e5;font-size:13px}}.check input{{margin-top:3px}}button{{width:100%;padding:13px;border:0;border-radius:11px;background:linear-gradient(135deg,#577dff,#7665df);color:white;font:inherit;font-weight:850;cursor:pointer}}.error{{color:#ff9bad}}small{{display:block;color:#8296b8;margin-top:15px;line-height:1.5}}
</style></head><body><main class="card"><div class="mark">D</div><h1>Reset Owner password</h1>
<p>This one-time recovery link is valid for 30 minutes. Confirm the runner identity before choosing a new password.</p>
<div class="identity"><span>RUNNER</span><b>{runner_id}</b><span>GitHub owner</span><b>{owner_login}</b></div>
{error_html}
<form method="post" action="/reset/{escaped_token}">
<label for="runner_confirmation">Type the exact runner ID to confirm ownership</label>
<input id="runner_confirmation" name="runner_confirmation" type="text" autocomplete="off" required>
<label for="new_password">New password (at least 12 characters)</label>
<input id="new_password" name="new_password" type="password" minlength="12" maxlength="256" autocomplete="new-password" required>
<label for="confirm_password">Confirm new password</label>
<input id="confirm_password" name="confirm_password" type="password" minlength="12" maxlength="256" autocomplete="new-password" required>
<label class="check"><input type="checkbox" name="owner_confirmation" value="yes" required><span>I confirm that this runner belongs to me and I am authorized to change its Owner password.</span></label>
<button type="submit">Confirm and reset password</button>
</form><small>The password is stored as a PBKDF2-SHA256 hash. It is never shown in workflow logs or saved as plaintext.</small>
</main></body></html>"""


@app.post("/dashboard/reset-password")
def dashboard_create_password_reset():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid runner ID."), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked"):
            return jsonify(ok=False, error="Runner not found or revoked."), 404
        if instance.get("resetted"):
            return jsonify(ok=False, error="UNAVAILABLE: Reset password is disabled while this instance is RESETTED."), 423
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner" or not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner.get("password", ""))):
            return jsonify(ok=False, error="Private Owner credential record is unavailable."), 409
        store = load_password_resets()
        tokens = store.setdefault("tokens", {})
        now_epoch = int(time.time())
        for old_digest, old_entry in list(tokens.items()):
            expired = not isinstance(old_entry, dict) or int(old_entry.get("expires_at_epoch", 0)) <= now_epoch
            if expired or old_entry.get("instance_id") == instance_id:
                tokens.pop(old_digest, None)
        token = secrets.token_urlsafe(128)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires = int(time.time()) + PASSWORD_RESET_TTL_SECONDS
        tokens[digest] = {
            "instance_id": instance_id,
            "owner_login": str(instance.get("account_login", "runner owner")),
            "repository": str(instance.get("repository", "")),
            "created_at": utc_now(),
            "expires_at_epoch": expires,
            "used": False,
        }
        atomic_json(PASSWORD_RESETS_PATH, store)
        persist_paths([PASSWORD_RESETS_PATH], f"UMN: issue one-time Owner password reset for {instance_id}")
    return jsonify(ok=True, instance_id=instance_id,
                   reset_url=f"{RESET_BASE_URL}/reset/{token}",
                   expires_at=datetime.fromtimestamp(expires, timezone.utc).isoformat(timespec="seconds"),
                   expires_in_seconds=PASSWORD_RESET_TTL_SECONDS)


@app.get("/reset/<token>")
def password_reset_form(token):
    _, _, entry = lookup_password_reset(token)
    response = app.make_response(password_reset_html(token, entry))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


@app.post("/reset/<token>")
def password_reset_submit(token):
    digest, store, entry = lookup_password_reset(token)
    runner_confirmation = request.form.get("runner_confirmation", "")
    password = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if runner_confirmation != str(entry.get("instance_id", "")):
        response = app.make_response(password_reset_html(token, entry, "Runner identity did not match."))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    if request.form.get("owner_confirmation") != "yes":
        response = app.make_response(password_reset_html(token, entry, "Ownership confirmation is required."))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    if len(password) < 12 or len(password) > 256 or password != confirm:
        reason = "Passwords must match and contain between 12 and 256 characters."
        response = app.make_response(password_reset_html(token, entry, reason))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    instance_id = str(entry.get("instance_id", ""))
    with LOCK:
        # Re-read token and all records under the lock to prevent replay/race conditions.
        _, store, entry = lookup_password_reset(token)
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked"):
            abort(404)
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner":
            abort(404)
        salt = secrets.token_hex(16)
        digest_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 260000).hex()
        owner["password"] = salt + "$" + digest_hash
        atomic_json(credential_path, users)
        now = utc_now()
        instance["credential_version"] = int(instance.get("credential_version", 1)) + 1
        instance["credential_update_pending"] = True
        instance["credential_update_created_at"] = now
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry)
        store.setdefault("tokens", {}).pop(hashlib.sha256(token.encode("ascii")).hexdigest(), None)
        atomic_json(PASSWORD_RESETS_PATH, store)
        persist_paths([credential_path, DB_PATH, PASSWORD_RESETS_PATH],
                      f"UMN: Owner password reset completed for {instance_id}")
    response = app.make_response("""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Password updated</title><body style="font:16px system-ui;background:#0b1020;color:#edf3ff;display:grid;place-items:center;min-height:100vh"><main style="max-width:520px;padding:32px;background:#182641;border:1px solid #344968;border-radius:18px"><h1>Password updated ✓</h1><p>Your Owner password was changed successfully. An online runner will receive the update from Admin; an offline runner will apply it during its next startup.</p><p>You can now close this page.</p></main></body></html>""")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/dashboard/share/<instance_id>")
def dashboard_get_share(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        return jsonify(ok=True, invite_url=get_tailscale_share_url(instance_id))
    except Exception as exc:
        return jsonify(ok=False, error=str(exc)), 503


@app.post("/dashboard/share")
def dashboard_create_share():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        created = create_tailscale_share(instance_id, force=True)
        return jsonify(ok=True, invite_url=created["invite_url"], invite_id=created["invite_id"])
    except Exception as exc:
        app.logger.warning("Manual Tailscale share creation failed for %s: %s", instance_id, exc)
        return jsonify(ok=False, error=str(exc)), 503


@app.post("/dashboard/revoke")
def dashboard_revoke():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=False, error="Instance not found."), 404
        record["revoked"] = True
        record["status"] = "revoked"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: revoke instance {instance_id}")
    return jsonify(ok=True, revoked=True, instance_id=instance_id)


@app.post("/dashboard/lock")
def dashboard_lock():
    if not dashboard_authenticated(): abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload): abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id): return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record: return jsonify(ok=False, error="Instance not found."), 404
        now = utc_now()
        record.update(locked=True, lock_reason="Locked by Master Admin", lock_updated_at=now,
                      lock_updated_by="master-admin", policy_version=int(record.get("policy_version", 1))+1,
                      status="locked")
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry); write_hosts(registry)
        commit_registry(f"UMN: lock instance {instance_id}")
        commands = load_commands()
        cancelled = 0
        for queued in commands.setdefault("commands", []):
            if queued.get("instance_id") == instance_id and queued.get("status") == "queued":
                queued["status"] = "failed"
                queued["result"] = "Cancelled by Master Admin lock; will not execute after Unlock."
                queued["completed_at"] = now
                cancelled += 1
        commands["updated_at"] = now
        atomic_json(COMMANDS_PATH, commands)
        persist_paths([COMMANDS_PATH], f"UMN: lock {instance_id}; cancel {cancelled} queued commands")
    return jsonify(ok=True, locked=True, instance_id=instance_id)


@app.post("/dashboard/unlock")
def dashboard_unlock():
    if not dashboard_authenticated(): abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload): abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id): return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record: return jsonify(ok=False, error="Instance not found."), 404
        now = utc_now()
        record.update(locked=False, lock_reason="", lock_updated_at=now, lock_updated_by="master-admin",
                      policy_version=int(record.get("policy_version", 1))+1, status="offline")
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry); write_hosts(registry)
        commit_registry(f"UMN: unlock instance {instance_id}")
        commands = load_commands()
        cancelled = 0
        for queued in commands.setdefault("commands", []):
            if queued.get("instance_id") == instance_id and queued.get("status") == "queued":
                queued["status"] = "failed"
                queued["result"] = "Stale command discarded during Unlock; issue a new command."
                queued["completed_at"] = now
                cancelled += 1
        if cancelled:
            commands["updated_at"] = now
            atomic_json(COMMANDS_PATH, commands)
            persist_paths([COMMANDS_PATH], f"UMN: discard stale commands on unlock for {instance_id}")
    return jsonify(ok=True, locked=False, instance_id=instance_id)


def cancel_instance_workflow(instance):
    """Cancel and confirm only the GitHub Actions run bound to this instance."""
    repository = str(instance.get("repository", ""))
    run_id = str(instance.get("run_id", ""))
    if not REPOSITORY_RE.fullmatch(repository) or not run_id.isdigit():
        raise RuntimeError("Cannot safely cancel this runner: its repository or workflow run ID is missing.")
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    run_url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    cancel_response = requests.post(run_url + "/cancel", headers=headers, timeout=20)
    if cancel_response.status_code == 404:
        missing = requests.get(run_url, headers=headers, timeout=15)
        if missing.status_code in (404, 410):
            return {"run_id": run_id, "status": "completed", "conclusion": "not_found", "html_url": ""}
        if missing.status_code == 200 and missing.json().get("status") == "completed":
            run = missing.json()
            return {"run_id": run_id, "status": "completed",
                    "conclusion": str(run.get("conclusion") or "unknown"),
                    "html_url": str(run.get("html_url") or "")}
    if cancel_response.status_code not in (202, 409):
        raise RuntimeError(
            f"GitHub rejected the safe-shutdown fallback for {repository} run {run_id} "
            f"(HTTP {cancel_response.status_code})."
        )
    deadline = time.time() + 90
    while time.time() < deadline:
        status_response = requests.get(run_url, headers=headers, timeout=15)
        if status_response.status_code != 200:
            raise RuntimeError(
                f"Unable to verify shutdown of {repository} run {run_id} "
                f"(HTTP {status_response.status_code})."
            )
        run = status_response.json()
        if run.get("status") == "completed":
            return {
                "run_id": run_id,
                "status": "completed",
                "conclusion": str(run.get("conclusion") or "unknown"),
                "html_url": str(run.get("html_url") or ""),
            }
        time.sleep(2)
    raise RuntimeError(f"GitHub accepted cancellation, but run {run_id} did not finish within 90 seconds.")


def restore_reset_jobs():
    global RESET_ACTIVE_JOB
    data = read_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": {}})
    jobs = data.get("jobs", {})
    if not isinstance(jobs, dict):
        raise RuntimeError("Invalid persistent Reset All job store.")
    with RESET_JOBS_LOCK:
        RESET_JOBS.clear()
        RESET_JOBS.update({str(key): value for key, value in jobs.items() if isinstance(value, dict)})
        active = [
            (str(key), value) for key, value in RESET_JOBS.items()
            if value.get("status") in {"queued", "running"}
        ]
        RESET_ACTIVE_JOB = max(active, key=lambda pair: str(pair[1].get("updated_at", "")))[0] if active else None

        # A previous build could mark Reset All failed solely because an
        # unrelated stale START remained queued after the shutdown had already
        # been confirmed. That is a recoverable checkpoint, not a terminal
        # reset failure. Re-open only this known-safe failure signature.
        if RESET_ACTIVE_JOB is None:
            retryable = [
                (key, value) for key, value in RESET_JOBS.items()
                if value.get("status") == "failed"
                and value.get("reset_applied") is True
                and str(value.get("error", "")) == "A stale command remained in the queue after Reset All."
            ]
            if retryable:
                recovery_id, recovery_job = max(
                    retryable, key=lambda pair: str(pair[1].get("updated_at", ""))
                )
                recovery_job.update({
                    "status": "running",
                    "phase": "recovery",
                    "progress": max(62, min(95, int(recovery_job.get("progress", 62)))),
                    "message": "Recovering a previously interrupted Reset All verification checkpoint…",
                    "error": None,
                    "updated_at": utc_now(),
                })
                RESET_ACTIVE_JOB = recovery_id
                atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})

    # Upgrade recovery for Reset All jobs created by the older in-memory-only
    # implementation. The registry epoch and reset_command_id are durable, so
    # safely reconstruct the unfinished shutdown-verification phase once.
    registry = load_registry()
    registry_epoch = int(registry.get("registration_epoch", 1))
    known_epochs = [
        int(value.get("registration_epoch") or 0)
        for value in RESET_JOBS.values() if isinstance(value, dict)
    ]
    if RESET_ACTIVE_JOB is None and registry_epoch > max(known_epochs or [0]):
        reset_records = {
            str(instance_id): dict(record)
            for instance_id, record in registry.get("instances", {}).items()
            if record.get("resetted") and record.get("unregistered") and record.get("reset_command_id")
        }
        if reset_records:
            recovery_id = f"legacy-reset-recovery-{registry_epoch}"
            with RESET_JOBS_LOCK:
                RESET_JOBS[recovery_id] = {
                    "ok": True, "job_id": recovery_id, "status": "running",
                    "phase": "legacy_recovery", "progress": 72,
                    "message": "Recovering a Reset All interrupted before job-state persistence was introduced…",
                    "registration_epoch": registry_epoch,
                    "shutdown_targets": reset_records, "reset_applied": True,
                    "created_at": utc_now(), "updated_at": utc_now(),
                }
                RESET_ACTIVE_JOB = recovery_id
                atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
            try:
                persist_paths([RESET_JOB_PATH], f"UMN: recover legacy Reset All epoch {registry_epoch}")
            except Exception:
                app.logger.warning("Legacy Reset All recovery state could not be pushed yet; the worker will retry at its first checkpoint.", exc_info=True)
    if RESET_ACTIVE_JOB:
        try:
            persist_paths([RESET_JOB_PATH],
                          f"UMN: resume recoverable Reset All checkpoint {RESET_ACTIVE_JOB}")
        except Exception:
            app.logger.warning(
                "Recoverable Reset All checkpoint %s is active locally; its durable update will retry at the next worker checkpoint.",
                RESET_ACTIVE_JOB, exc_info=True
            )
    return RESET_ACTIVE_JOB


def update_reset_job(job_id, **changes):
    with RESET_JOBS_LOCK:
        job = RESET_JOBS.get(job_id)
        if job is not None:
            job.update(changes)
            job["updated_at"] = utc_now()
            atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
    if job is not None:
        try:
            persist_paths([RESET_JOB_PATH], f"UMN: update Reset All job {job_id}")
        except Exception:
            # Progress is already atomically written to the runner's local
            # registry. Do not abort the reset worker on a transient Git push;
            # the next checkpoint retries the latest complete job snapshot.
            app.logger.warning("Reset All job %s progress persistence is pending; worker will continue and retry.", job_id, exc_info=True)


def run_reset_all_job(job_id):
    global RESET_ACTIVE_JOB
    try:
        saved_job = RESET_JOBS.get(job_id, {})
        if saved_job.get("reset_applied"):
            # A cancelled Admin workflow restarts this worker from the durable
            # checkpoint. Preserve the last completed phase/progress instead
            # of visually restarting Reset All at 5%.
            update_reset_job(
                job_id,
                status="running",
                phase=str(saved_job.get("phase") or "recovery"),
                progress=max(0, min(99, int(saved_job.get("progress", 0)))),
                message=f"Resuming Reset All from saved phase: {saved_job.get('phase') or 'recovery'}…",
            )
        else:
            update_reset_job(job_id, status="running", phase="preparing", progress=5,
                             message="Preparing the master reset…")
        shutdown_ids = []
        shutdown_targets = {}
        with LOCK:
            registry = load_registry()
            commands = load_commands()
            job = RESET_JOBS.get(job_id, {})
            epoch = int(job.get("registration_epoch") or (int(registry.get("registration_epoch", 1)) + 1))
            now = utc_now()
            instances = registry.setdefault("instances", {})
            reset_already_applied = (
                int(registry.get("registration_epoch", 1)) >= epoch
                and all(bool(record.get("resetted")) and bool(record.get("unregistered"))
                        for record in instances.values())
            )
            if reset_already_applied:
                saved_targets = job.get("shutdown_targets", {})
                if isinstance(saved_targets, dict):
                    shutdown_targets = {str(key): value for key, value in saved_targets.items()
                                        if isinstance(value, dict)}
                shutdown_ids = list(shutdown_targets)

                # A stale START may have been queued by an older Admin process
                # while the reset checkpoint was active. It must never survive
                # into the next registration epoch. Keep it as audit history,
                # but mark it cancelled rather than deleting its record.
                stale_commands_changed = False
                stale_start_lock_cleared = False
                for queued in commands.get("commands", []):
                    if (queued.get("instance_id") in shutdown_targets
                            and queued.get("status") == "queued"
                            and queued.get("command") != "end_session"):
                        queued["status"] = "cancelled"
                        queued["completed_at"] = utc_now()
                        queued["result"] = "Cancelled by resumed Reset All; command belongs to the previous registration epoch."
                        stale_commands_changed = True
                for instance_id in shutdown_targets:
                    current_record = instances.get(instance_id)
                    if current_record and (
                        current_record.get("start_requested_at")
                        or current_record.get("start_dispatch_url")
                    ):
                        current_record["start_requested_at"] = ""
                        current_record["start_dispatch_url"] = ""
                        stale_start_lock_cleared = True
                if stale_commands_changed or stale_start_lock_cleared:
                    now = utc_now()
                    commands["updated_at"] = now
                    registry["updated_at"] = now
                    atomic_json(COMMANDS_PATH, commands)
                    atomic_json(DB_PATH, registry)
                    write_hosts(registry)
                    persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                                  f"UMN: reconcile stale START locks and commands during Reset All recovery {job_id}")

                update_reset_job(job_id, progress=max(62, int(job.get("progress", 0))),
                                 phase="shutdown_wait",
                                 message="Resuming the interrupted Reset All shutdown verification…")
            else:
                reset_commands = []
                update_reset_job(job_id, progress=18, phase="marking_instances",
                                 registration_epoch=epoch,
                                 message="Marking every registered instance RESETTED…")
                for instance_id, record in instances.items():
                    record["resetted"] = True
                    record["unregistered"] = True
                    record["reset_at"] = record.get("reset_at") or now
                    record["reset_reason"] = "DASHBIRD Reset All"
                    record["status"] = "resetted"
                    record["locked"] = False
                    record["lock_reason"] = ""
                    record["lock_updated_at"] = now
                    record["lock_updated_by"] = "DASHBIRD Reset All"
                    record["revoked"] = False
                    record["policy_version"] = int(record.get("policy_version", 1)) + 1
                    record["credential_update_pending"] = False
                    record["start_requested_at"] = ""
                    record["start_dispatch_url"] = ""
                    try:
                        last = datetime.fromisoformat(str(record.get("last_seen", "")).replace("Z", "+00:00"))
                        runner_recent = (datetime.now(timezone.utc) - last).total_seconds() <= 90
                    except Exception:
                        runner_recent = False
                    if runner_recent:
                        command_id = f"cmd-{int(time.time())}-{os.urandom(4).hex()}"
                        reset_commands.append({
                            "command_id": command_id, "instance_id": instance_id,
                            "command": "end_session", "console_command": "",
                            "created_at": now, "status": "queued",
                            "reason": "DASHBIRD Reset All",
                        })
                        record["reset_command_id"] = command_id
                        shutdown_ids.append(instance_id)
                        shutdown_targets[instance_id] = dict(record)
                    else:
                        record["reset_command_id"] = ""
                # Save the resume targets before publishing the registry transition.
                update_reset_job(job_id, shutdown_targets=shutdown_targets,
                                 reset_applied=True, phase="publishing_reset",
                                 progress=55, message="Saving RESETTED states and safe-shutdown targets…")
                commands = {"schema_version": 1, "updated_at": now, "commands": reset_commands}
                registry["registration_epoch"] = epoch
                registry["updated_at"] = now
                atomic_json(DB_PATH, registry)
                write_hosts(registry)
                atomic_json(COMMANDS_PATH, commands)
                persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                              "UMN: Reset All - preserve instances as RESETTED and request safe shutdown")
                update_reset_job(job_id, progress=62, phase="shutdown_wait",
                                 message="RESETTED states and safe-shutdown requests saved.")
        update_reset_job(job_id, progress=72, message=f"Waiting for safe shutdown acknowledgements ({len(shutdown_ids)} active instances)…")
        # Give the signed agent command a short window to stop gracefully.
        # Older runners may reject the RESETTED policy before processing it;
        # those are cancelled through the already-installed GitHub App below.
        deadline = time.time() + 20
        pending_ids = set(shutdown_ids)
        failed_ids = set()
        while pending_ids and time.time() < deadline:
            with LOCK:
                current = load_commands().get("commands", [])
                for instance_id in list(pending_ids):
                    target = shutdown_targets.get(instance_id, {})
                    reset_command_id = str(target.get("reset_command_id") or "")
                    item = next((
                        entry for entry in current
                        if reset_command_id and entry.get("command_id") == reset_command_id
                    ), None)
                    if item is None:
                        # Legacy recovery may have a replacement end_session
                        # acknowledgement but retain an older reset_command_id.
                        # Match a confirmed shutdown, never the last arbitrary
                        # command for this instance (which may be a stale START).
                        item = next((
                            entry for entry in current
                            if entry.get("instance_id") == instance_id
                            and entry.get("command") == "end_session"
                            and entry.get("status") in {"completed", "failed"}
                        ), None)
                    if item and item.get("status") == "completed":
                        pending_ids.discard(instance_id)
                    elif item and item.get("status") == "failed":
                        pending_ids.discard(instance_id)
                        failed_ids.add(instance_id)
                    elif item is None:
                        # No durable shutdown acknowledgement exists. Fall back
                        # to the exact workflow ID captured in the reset snapshot.
                        pending_ids.discard(instance_id)
                        failed_ids.add(instance_id)
            if pending_ids:
                time.sleep(1)
        fallback_ids = pending_ids | failed_ids
        for instance_id in sorted(fallback_ids):
            update_reset_job(
                job_id, progress=82,
                message=f"Agent did not acknowledge shutdown for {instance_id}; requesting verified GitHub workflow cancellation…"
            )
            cancellation = cancel_instance_workflow(shutdown_targets[instance_id])
            with LOCK:
                commands = load_commands()
                target = shutdown_targets.get(instance_id, {})
                reset_command_id = str(target.get("reset_command_id") or "")
                item = next((
                    entry for entry in commands.get("commands", [])
                    if reset_command_id and entry.get("command_id") == reset_command_id
                ), None)
                if item is None:
                    item = next((
                        entry for entry in commands.get("commands", [])
                        if entry.get("instance_id") == instance_id
                        and entry.get("command") == "end_session"
                    ), None)
                if item is not None:
                    item["status"] = "completed"
                    item["result"] = (
                        "GitHub Actions cleanup confirmed: "
                        + cancellation["conclusion"]
                    )
                    item["completed_at"] = utc_now()
                    commands["updated_at"] = item["completed_at"]
                    atomic_json(COMMANDS_PATH, commands)
                    persist_paths(
                        [COMMANDS_PATH],
                        f"UMN: confirm fallback workflow shutdown for {instance_id}",
                    )
            pending_ids.discard(instance_id)
            failed_ids.discard(instance_id)

        if pending_ids or failed_ids:
            raise RuntimeError(
                "Safe shutdown could not be confirmed for: "
                + ", ".join(sorted(pending_ids | failed_ids))
            )

        # Keep completed shutdown acknowledgements as audit history. The
        # command poller selects only queued items, so completed entries cannot
        # be replayed and no extra Git push is needed for cosmetic cleanup.

        update_reset_job(job_id, progress=92, message="Verifying preserved instances and cleared command queue…")
        with LOCK:
            verified_registry = load_registry()
            verified_commands = load_commands()
            verified_instances = verified_registry.get("instances", {})
            if set(verified_instances) != set(instances):
                raise RuntimeError("One or more registered instances were lost during Reset All.")
            if any(not item.get("resetted") or item.get("status") != "resetted" for item in verified_instances.values()):
                raise RuntimeError("One or more instances did not retain the RESETTED state.")
            if any(item.get("status") == "queued" and item.get("command") != "end_session"
                   for item in verified_commands.get("commands", [])):
                raise RuntimeError("A stale non-shutdown command remained queued after Reset All.")
            if not DB_PATH.is_file() or not COMMANDS_PATH.is_file() or not HOSTS_PATH.is_file():
                raise RuntimeError("One or more central database files are missing after reset.")
        update_reset_job(job_id, status="completed", phase="completed", progress=100,
                         message="Reset All complete. Instances preserved as RESETTED; active workflows acknowledged safe shutdown.",
                         registration_epoch=epoch, registered_runners=len(instances),
                         resetted_runners=len(instances), shutdown_requested=len(shutdown_ids),
                         locked_states=0, error=None)
    except Exception as exc:
        app.logger.exception("DASHBIRD master reset job failed")
        update_reset_job(job_id, status="failed", phase="failed",
                         message="Reset All marked instances RESETTED, but safe shutdown/verification did not fully complete.",
                         error=str(exc)[:700])
    finally:
        with RESET_JOBS_LOCK:
            if RESET_ACTIVE_JOB == job_id:
                RESET_ACTIVE_JOB = None

@app.post("/dashboard/reset-runners")
def dashboard_reset_runners():
    global RESET_ACTIVE_JOB
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload) or payload.get("confirmation") != "RESET ALL RUNNERS":
        abort(403)
    with RESET_JOBS_LOCK:
        if RESET_ACTIVE_JOB and RESET_JOBS.get(RESET_ACTIVE_JOB, {}).get("status") in {"queued", "running"}:
            return jsonify(ok=True, job_id=RESET_ACTIVE_JOB, status="running",
                           message="A master reset is already in progress."), 202
        job_id = secrets.token_urlsafe(18)
        RESET_JOBS[job_id] = {
            "ok": True,
            "job_id": job_id,
            "status": "queued",
            "phase": "queued",
            "progress": 0,
            "message": "Reset queued…",
            "registration_epoch": None,
            "shutdown_targets": {},
            "reset_applied": False,
            "created_at": utc_now(),
            "updated_at": utc_now(),
        }
        RESET_ACTIVE_JOB = job_id
        atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
        persist_paths([RESET_JOB_PATH], f"UMN: queue Reset All job {job_id}")
        for old_id in list(RESET_JOBS)[:-20]:
            RESET_JOBS.pop(old_id, None)
    worker = threading.Thread(target=run_reset_all_job, args=(job_id,), daemon=True,
                              name="umn-master-reset")
    worker.start()
    return jsonify(ok=True, job_id=job_id, status="queued", message="Master reset started."), 202


@app.get("/dashboard/reset-runners/status/<job_id>")
def dashboard_reset_runners_status(job_id):
    if not dashboard_authenticated():
        abort(401)
    with RESET_JOBS_LOCK:
        job = RESET_JOBS.get(job_id)
        if job is None:
            return jsonify(ok=False, error="Reset job not found in the persistent Admin registry."), 404
        return jsonify(dict(job))


@app.post("/dashboard/command")
def dashboard_command():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    command = str(payload.get("command", "")).lower()
    console_command = str(payload.get("console_command", "")).strip()
    if not INSTANCE_ID_RE.fullmatch(instance_id) or command not in {"start", "stop", "restart", "status", "console", "end_session", "emergency", "save_all", "list", "tps", "help", "whitelist_on", "whitelist_off", "weather_clear", "time_day", "time_night", "difficulty_peaceful", "difficulty_easy", "difficulty_normal", "difficulty_hard", "save_on", "save_off", "keep_inventory_on", "keep_inventory_off", "mob_griefing_on", "mob_griefing_off", "daylight_cycle_on", "daylight_cycle_off", "weather_cycle_on", "weather_cycle_off", "fire_tick_on", "fire_tick_off", "mob_spawning_on", "mob_spawning_off", "insomnia_on", "insomnia_off", "announce_advancements_on", "announce_advancements_off", "command_feedback_on", "command_feedback_off", "death_messages_on", "death_messages_off", "weather_rain", "weather_thunder", "time_noon", "time_midnight", "time_sunrise", "time_sunset", "set_world_spawn", "spawnpoint_all", "clear_effects_all", "recipe_unlock_all", "locate_village", "locate_stronghold", "locate_ancient_city", "locate_trial_chambers", "locate_mansion", "locate_monument"}:
        return jsonify(ok=False, error="Invalid command."), 400
    if command == "console" and (not console_command or len(console_command) > 256 or "\n" in console_command or "\r" in console_command):
        return jsonify(ok=False, error="Console command must be 1–256 characters on one line."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=False, error="Instance not found."), 404
        if record.get("revoked"):
            return jsonify(ok=False, error="ACCESS DENIED: this instance has been revoked."), 423
        if record.get("locked"):
            return jsonify(ok=False, error="ACCESS DENIED: runner is locked by Master Admin."), 423
        if command == "start":
            # Check both memory and the durable job file. This prevents a START
            # from slipping through after an Admin restart but before a resumed
            # Reset All worker has re-established its in-memory lock.
            persisted_reset_jobs = read_json(
                RESET_JOB_PATH, {"schema_version": 1, "jobs": {}}
            ).get("jobs", {})
            persisted_active = [
                value for value in persisted_reset_jobs.values()
                if isinstance(value, dict) and value.get("status") in {"queued", "running"}
            ] if isinstance(persisted_reset_jobs, dict) else []
            with RESET_JOBS_LOCK:
                active_reset = RESET_JOBS.get(RESET_ACTIVE_JOB) if RESET_ACTIVE_JOB else None
                if (active_reset and active_reset.get("status") in {"queued", "running"}) or persisted_active:
                    return jsonify(
                        ok=False,
                        error="Reset All is still running or recovering from its last checkpoint; START is locked until recovery completes.",
                        active_reset_job=(active_reset or max(
                            persisted_active, key=lambda value: str(value.get("updated_at", ""))
                        )).get("job_id")
                    ), 409
        resetted = bool(record.get("resetted"))
        try:
            last = datetime.fromisoformat(str(record.get("last_seen", "")).replace("Z", "+00:00"))
            heartbeat_recent = (datetime.now(timezone.utc)-last).total_seconds() <= 30
        except Exception:
            heartbeat_recent = False
        runner_connected = heartbeat_recent and not bool(record.get("revoked"))
        online = runner_connected
        minecraft_status = str(record.get("minecraft_status") or record.get("status") or "unknown")
        if resetted and command not in {"start", "stop", "end_session"}:
            return jsonify(ok=False, error="UNAVAILABLE: only START or STOP is available while this instance is RESETTED."), 423
        if resetted and command == "start" and runner_connected:
            return jsonify(
                ok=False,
                error=f"The Hosting workflow agent is still connected (Minecraft reported: {minecraft_status}). Use STOP and wait for the runner heartbeat to expire before starting a fresh registration."
            ), 409
        # RESETTED runners accept only the explicitly permitted end_session
        # command under their signed policy. Translate the dashboard STOP
        # action to that safe command so it is actually delivered.
        if resetted and command == "stop":
            command = "end_session"
        if command == "start" and not runner_connected:
            requested_at = str(record.get("start_requested_at", ""))
            try:
                recent_start = (datetime.now(timezone.utc) - datetime.fromisoformat(requested_at.replace("Z", "+00:00"))).total_seconds() < 150
            except Exception:
                recent_start = False
            if recent_start:
                return jsonify(ok=False, error="A start request for this instance is already being processed."), 409

            # Persist the START reservation and its command together before
            # dispatch. A freshly booted Hosting runner will receive this exact
            # command after registration; its workflow intentionally does not
            # start Minecraft merely because infrastructure came online.
            now = utc_now()
            previous_requested_at = record.get("start_requested_at", "")
            previous_dispatch_url = record.get("start_dispatch_url", "")
            record["start_requested_at"] = now
            record["start_dispatch_url"] = ""
            commands = load_commands()
            existing_start = next((
                item for item in commands.get("commands", [])
                if item.get("instance_id") == instance_id
                and item.get("command") == "start"
                and item.get("status") == "queued"
            ), None)
            start_item = existing_start or {
                "command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}",
                "instance_id": instance_id,
                "command": "start",
                "console_command": "",
                "created_at": now,
                "status": "queued",
                "reason": "DASHBIRD START",
            }
            if existing_start is None:
                commands.setdefault("commands", []).append(start_item)
            commands["updated_at"] = now
            registry["updated_at"] = now
            try:
                atomic_json(DB_PATH, registry)
                atomic_json(COMMANDS_PATH, commands)
                persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                              f"UMN: reserve START and queue Minecraft start for {instance_id}")
            except Exception as exc:
                record["start_requested_at"] = previous_requested_at
                record["start_dispatch_url"] = previous_dispatch_url
                commands["commands"] = [
                    item for item in commands.get("commands", [])
                    if item.get("command_id") != start_item.get("command_id")
                    or existing_start is not None
                ]
                atomic_json(DB_PATH, registry)
                atomic_json(COMMANDS_PATH, commands)
                app.logger.exception("Unable to persist START reservation and command for %s", instance_id)
                return jsonify(
                    ok=False,
                    error="START was not dispatched because the Admin registry could not safely persist its duplicate-prevention lock and start command.",
                    detail=f"{type(exc).__name__}: {str(exc)[:240]}",
                    retry_safe=False,
                ), 503

            try:
                dispatch = dispatch_instance_start(record)
            except Exception as exc:
                app.logger.exception("Unable to start registered instance %s", instance_id)
                record["start_requested_at"] = ""
                record["start_dispatch_url"] = ""
                commands = load_commands()
                commands["commands"] = [
                    item for item in commands.get("commands", [])
                    if item.get("command_id") != start_item.get("command_id")
                ]
                registry["updated_at"] = utc_now()
                commands["updated_at"] = registry["updated_at"]
                try:
                    atomic_json(DB_PATH, registry)
                    atomic_json(COMMANDS_PATH, commands)
                    persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                                  f"UMN: release failed START reservation for {instance_id}")
                except Exception:
                    app.logger.exception("Unable to release failed START reservation for %s", instance_id)
                return jsonify(ok=False, error=f"GitHub START failed: {type(exc).__name__}: {str(exc)[:350]}"), 502

            # GitHub has accepted the workflow at this point. Never turn that
            # successful dispatch into an HTTP 500 merely because the optional
            # post-dispatch URL/metadata update could not be pushed. The durable
            # pre-dispatch reservation prevents duplicate STARTs; the next
            # authenticated heartbeat reconciles the runner identity.
            persistence_warning = False
            record["start_dispatch_url"] = dispatch.get("html_url", "")
            registry["updated_at"] = utc_now()
            try:
                atomic_json(DB_PATH, registry)
                commit_registry(f"UMN: record START dispatch for {instance_id}")
            except Exception:
                persistence_warning = True
                app.logger.exception(
                    "GitHub accepted START for %s, but post-dispatch metadata persistence is pending",
                    instance_id,
                )
            return jsonify(ok=True, dispatched=True, instance_id=instance_id,
                           workflow_run_id=dispatch.get("workflow_run_id"),
                           workflow_url=dispatch.get("html_url"), ref=dispatch.get("ref"),
                           already_active=bool(dispatch.get("already_active")),
                           persistence_warning=persistence_warning)
        if command == "end_session" and not runner_connected:
            try:
                cancelled = cancel_active_hosting_workflows(record)
            except Exception as exc:
                app.logger.exception("Unable to stop disconnected Hosting workflow for %s", instance_id)
                return jsonify(ok=False, error=f"STOP could not safely verify workflow cancellation: {type(exc).__name__}: {str(exc)[:300]}"), 502
            if not cancelled:
                return jsonify(ok=False, error="Runner is disconnected and no active Hosting workflow was found to stop."), 409
            return jsonify(ok=True, dispatched=True, cancelled_workflows=cancelled,
                           instance_id=instance_id,
                           message="GitHub confirmed cancellation of the active Hosting workflow(s).")
        # Online START/STOP commands are delivered to the existing runner agent.
        commands = load_commands()
        previous_commands = copy.deepcopy(commands)
        item = {"command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}", "instance_id": instance_id, "command": command, "console_command": console_command if command == "console" else "", "created_at": utc_now(), "status": "queued"}
        commands.setdefault("commands", []).append(item)
        commands["updated_at"] = item["created_at"]
        atomic_json(COMMANDS_PATH, commands)
        try:
            persist_paths([COMMANDS_PATH], f"UMN: queue {command} for {instance_id}")
        except Exception as exc:
            # Do not leave an uncommitted command in the live queue. Restore the
            # exact pre-command snapshot; the durable repository remains the
            # source of truth and the user may retry safely after recovery.
            atomic_json(COMMANDS_PATH, previous_commands)
            app.logger.exception("Unable to persist %s command for %s; queue snapshot restored.", command, instance_id)
            return jsonify(
                ok=False,
                error=f"{command.upper()} was not queued because Admin could not durably save the command.",
                detail=f"{type(exc).__name__}: {str(exc)[:300]}",
                retry_safe=True,
            ), 503
    return jsonify(ok=True, command=item, dispatched=False)


@app.post("/api/v1/commands/result")
def command_result():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    command_id = str(payload.get("command_id", ""))
    result = str(payload.get("result", ""))[:500]
    status = str(payload.get("status", "completed"))
    if status not in {"completed", "failed"}:
        return jsonify(ok=False, error="invalid_status"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record or record.get("tailscale_ip") != remote_ip:
            abort(403)
        commands = load_commands()
        previous_commands = copy.deepcopy(commands)
        item = next((x for x in commands.get("commands", []) if x.get("command_id") == command_id and x.get("instance_id") == instance_id), None)
        if not item:
            return jsonify(ok=False, error="command_not_found"), 404
        item["status"] = status
        item["result"] = result
        item["completed_at"] = utc_now()
        commands["updated_at"] = item["completed_at"]
        atomic_json(COMMANDS_PATH, commands)
        try:
            persist_paths([COMMANDS_PATH], f"UMN: {status} command {command_id}")
        except Exception as exc:
            atomic_json(COMMANDS_PATH, previous_commands)
            app.logger.exception("Unable to persist result for command %s; prior queue state restored.", command_id)
            return jsonify(
                ok=False,
                error="Command result was not committed; the previous durable command state was restored.",
                detail=f"{type(exc).__name__}: {str(exc)[:300]}",
                retry_safe=True,
            ), 503
    return jsonify(ok=True, command_id=command_id, status=status)



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=ADMIN_IP or "127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    if not ADMIN_IP:
        app.logger.warning("UMN_ADMIN_TAILSCALE_IP is not set; API will bind to the supplied host.")
    active_reset = restore_reset_jobs()
    if active_reset:
        app.logger.warning("Resuming persisted Reset All job %s after Admin session restart.", active_reset)
        threading.Thread(target=run_reset_all_job, args=(active_reset,), daemon=True,
                         name="umn-reset-resume").start()
    threading.Thread(target=stale_instance_sweeper, daemon=True).start()
    threading.Thread(target=ssh_session_sweeper, daemon=True, name="umn-ssh-session-sweeper").start()
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
