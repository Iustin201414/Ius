#!/usr/bin/env bash
set -euo pipefail

STATE_PATH="/var/lib/tailscale/tailscaled.state"
mkdir -p database runtime
if ! sudo test -s "$STATE_PATH"; then
  echo "::error::Admin Tailscale state file is missing; refusing to lose the persistent device identity."
  exit 1
fi
trap 'rm -f runtime/admin-tailscaled-state.b64' EXIT
sudo base64 -w0 "$STATE_PATH" > runtime/admin-tailscaled-state.b64

python3 - <<'PY'
import base64
import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

private_key=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").strip()
slash=chr(92)
private_key=private_key.replace(chr(13)+chr(10),chr(10))
private_key=private_key.replace(slash+"r"+slash+"n",chr(10))
private_key=private_key.replace(slash+"n",chr(10))
if not private_key:
    raise SystemExit("Admin state-encryption root is unavailable.")
token=os.environ.get("GH_TOKEN","").strip()
repository=os.environ.get("GITHUB_REPOSITORY","Iustin-dev2014/Admin").strip()
branch=os.environ.get("GITHUB_REF_NAME","main").strip() or "main"
if not token or repository != "Iustin-dev2014/Admin":
    raise SystemExit("GitHub Contents API credentials or repository identity are invalid.")

state=base64.b64decode(Path("runtime/admin-tailscaled-state.b64").read_text().strip(),validate=True)
if not state or len(state)>8*1024*1024:
    raise SystemExit("Admin Tailscale state has an invalid size.")

status=subprocess.run(["tailscale","status","--json"],check=True,capture_output=True,text=True)
status_data=json.loads(status.stdout)
self_data=status_data.get("Self") or {}
device_record={
    "schema_version":1,
    "identity":"umn-admin",
    "device_id":str(self_data.get("ID","")),
    "hostname":str(self_data.get("HostName","umn-admin")),
    "tailscale_ips":[str(x) for x in (self_data.get("TailscaleIPs") or [])],
    "tags":list(self_data.get("Tags") or []),
}
if (str(status_data.get("BackendState","")).lower()!="running"
        or not device_record["device_id"]
        or "tag:umn-admin" not in device_record["tags"]
        or not device_record["tailscale_ips"]
        or self_data.get("Online") is False):
    raise SystemExit("Admin Tailscale device is not verified online; refusing to save incomplete device metadata.")

key=hashlib.sha256(b"UMN-ADMIN-TAILSCALE-STATE-V1"+bytes([0])+private_key.encode("utf-8")).digest()
nonce=secrets.token_bytes(12)
ciphertext=AESGCM(key).encrypt(nonce,state,b"umn-admin-tailscale-v1")
envelope={
    "schema_version":1,
    "identity":"umn-admin",
    "encryption":"AES-256-GCM",
    "nonce":base64.b64encode(nonce).decode("ascii"),
    "ciphertext":base64.b64encode(ciphertext).decode("ascii"),
}

headers={
    "Accept":"application/vnd.github+json",
    "Authorization":f"Bearer {token}",
    "X-GitHub-Api-Version":"2022-11-28",
}

def put_contents(path, content, message):
    url=f"https://api.github.com/repos/{repository}/contents/{path}"
    encoded=base64.b64encode(content).decode("ascii")
    for attempt in range(1,9):
        current=requests.get(url,headers=headers,params={"ref":branch},timeout=20)
        if current.status_code==200:
            sha=str(current.json().get("sha",""))
            if not sha:
                raise SystemExit(f"GitHub did not return the existing SHA for {path}.")
        elif current.status_code==404:
            sha=""
        else:
            raise SystemExit(f"Could not inspect {path} (HTTP {current.status_code}).")
        payload={"message":message,"content":encoded,"branch":branch}
        if sha:
            payload["sha"]=sha
        saved=requests.put(url,headers=headers,json=payload,timeout=30)
        if saved.status_code in (200,201):
            if saved.json().get("content",{}).get("path")!=path:
                raise SystemExit(f"GitHub returned an unexpected path while saving {path}.")
            print(f"[UMN Admin] Saved {path} through GitHub Contents API (attempt {attempt}/8).")
            return
        if saved.status_code not in (409,422):
            raise SystemExit(f"Could not save {path} (HTTP {saved.status_code}): {saved.text[:300]}")
        print(f"[UMN Admin] {path} changed concurrently; refreshing SHA (attempt {attempt}/8).")
        time.sleep(min(attempt,5))
    raise SystemExit(f"Could not save {path} after 8 conflict-safe attempts.")

metadata_path="database/admin-tailscale-device.json"
metadata_url=f"https://api.github.com/repos/{repository}/contents/{metadata_path}"
current=requests.get(metadata_url,headers=headers,params={"ref":branch},timeout=20)
if current.status_code==200:
    old_content=base64.b64decode(current.json().get("content",""),validate=False)
    old_record=json.loads(old_content.decode("utf-8"))
    if old_record.get("device_id") and old_record["device_id"]!=device_record["device_id"]:
        restored_existing=os.environ.get("UMN_ADMIN_TAILSCALE_RESTORED","false").strip().lower()=="true"
        if not restored_existing:
            raise SystemExit("Admin Tailscale Device ID changed during a first registration; refusing an unverified identity overwrite.")
        print(
            "[UMN Admin] Replacing stale GitHub device metadata after the encrypted daemon state "
            f"was restored and the live device was verified: {old_record['device_id']} -> {device_record['device_id']}."
        )
elif current.status_code!=404:
    raise SystemExit(f"Could not inspect Admin device metadata (HTTP {current.status_code}).")

# Persist the stable Device ID lock FIRST. If encrypted-state persistence
# subsequently fails, the next run sees metadata without state and fails closed
# instead of silently registering a second Admin node.
put_contents(
    metadata_path,
    (json.dumps(device_record,indent=2)+chr(10)).encode("utf-8"),
    "UMN: persist verified Admin Tailscale device metadata",
)
put_contents(
    "database/admin-tailscale-state.json",
    (json.dumps(envelope,indent=2)+chr(10)).encode("utf-8"),
    "UMN: persist encrypted Admin Tailscale identity",
)
print(f"[UMN Admin] Verified persistent Admin device saved: {device_record['device_id']} ({', '.join(device_record['tailscale_ips'])}).")
PY
