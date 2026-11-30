#!/usr/bin/env bash
set -euo pipefail

STATE_FILE="database/admin-tailscale-state.json"
STATE_PATH="/var/lib/tailscale/tailscaled.state"
mkdir -p database runtime

curl -fsSL --retry 5 --retry-delay 2 https://tailscale.com/install.sh | sh
sudo systemctl stop tailscaled 2>/dev/null || true
sudo install -d -m 0700 /var/lib/tailscale

RESTORED_EXISTING=false
export RESTORED_EXISTING
# A published device record without its encrypted daemon state is an orphan,
# not permission to register a replacement. Never silently create a second
# Admin node when a prior Tailscale identity is already known.
if [ ! -s "$STATE_FILE" ] && [ -s "database/admin-tailscale-device.json" ]; then
  python3 - <<'PY'
import json
from pathlib import Path
record=json.loads(Path("database/admin-tailscale-device.json").read_text(encoding="utf-8"))
print(f"[UMN Admin] Existing Tailscale device record: {record.get('device_id','unknown')} ({', '.join(record.get('tailscale_ips',[]))}).")
PY
  echo "::error::Admin Tailscale metadata exists but the encrypted daemon state is missing. Refusing to register a replacement device."
  exit 1
fi

if [ -s "$STATE_FILE" ]; then
  RESTORED_EXISTING=true
  echo "[UMN Admin] Restoring the existing persistent Tailscale device identity."
  python3 - <<'PY'
import base64, hashlib, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

private_key=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").strip()
private_key=private_key.replace("\r\n","\n").replace("\\r\\n","\\n").replace("\\n","\n")
if not private_key:
    raise SystemExit("Admin state-encryption root is unavailable.")
key=hashlib.sha256(b"UMN-ADMIN-TAILSCALE-STATE-V1\0"+private_key.encode("utf-8")).digest()
envelope=json.loads(Path("database/admin-tailscale-state.json").read_text(encoding="utf-8"))
if envelope.get("schema_version") != 1 or envelope.get("identity") != "umn-admin":
    raise SystemExit("Persistent Admin Tailscale state metadata is invalid.")
nonce=base64.b64decode(envelope["nonce"],validate=True)
ciphertext=base64.b64decode(envelope["ciphertext"],validate=True)
state=AESGCM(key).decrypt(nonce,ciphertext,b"umn-admin-tailscale-v1")
if not state or len(state)>8*1024*1024:
    raise SystemExit("Persistent Admin Tailscale state has an invalid size.")
Path("runtime/admin-tailscaled.state").write_bytes(state)
print(f"[UMN Admin] Decrypted the saved device state securely ({len(state)} bytes).")
PY
  sudo install -m 0600 runtime/admin-tailscaled.state "$STATE_PATH"
  rm -f runtime/admin-tailscaled.state
  sudo systemctl start tailscaled
  sudo tailscale up --hostname=umn-admin --advertise-tags=tag:umn-admin --accept-dns=false --operator="$USER"
  echo "[UMN Admin] Reconnected the same Tailscale device; no replacement node was created."
else
  echo "[UMN Admin] No saved device identity exists; creating the first persistent Admin node."
  sudo systemctl start tailscaled
  sudo tailscale up \
    --auth-key="${TS_CLIENT_SECRET}?ephemeral=false&preauthorized=true" \
    --advertise-tags=tag:umn-admin \
    --hostname=umn-admin \
    --accept-dns=false
  echo "[UMN Admin] First non-ephemeral Admin device registration completed."
fi

sudo tailscale set --operator="$USER" --accept-dns=false
ADMIN_IP=""
for attempt in $(seq 1 30); do
  ADMIN_IP="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
  if [ -n "$ADMIN_IP" ]; then break; fi
  sleep 2
done
if [ -z "$ADMIN_IP" ]; then
  echo "::error::Persistent Admin Tailscale device did not receive an IPv4 address."
  tailscale status || true
  exit 1
fi

tailscale status --json > runtime/admin-tailscale-status.json
python3 - <<'PY'
import json, os
from pathlib import Path
data=json.loads(Path("runtime/admin-tailscale-status.json").read_text(encoding="utf-8"))
self_data=data.get("Self",{})
device_id=str(self_data.get("ID",""))
if not device_id or "tag:umn-admin" not in self_data.get("Tags",[]):
    raise SystemExit("Tailscale Admin identity is missing its stable device ID or tag:umn-admin.")
metadata_path=Path("database/admin-tailscale-device.json")
hostname=str(self_data.get("HostName",""))
ips=[str(x) for x in (self_data.get("TailscaleIPs") or [])]
tags=list(self_data.get("Tags") or [])
if (str(data.get("BackendState","")).lower()!="running"
        or hostname!="umn-admin"
        or "tag:umn-admin" not in tags
        or not ips
        or self_data.get("Online") is False):
    raise SystemExit("Restored Admin device failed online, hostname, IP, or tag verification; metadata will not be changed.")
new_record={
    "schema_version":1,
    "identity":"umn-admin",
    "device_id":device_id,
    "hostname":hostname,
    "tailscale_ips":ips,
    "tags":tags,
}
if metadata_path.is_file():
    metadata=json.loads(metadata_path.read_text(encoding="utf-8"))
    old_id=str(metadata.get("device_id",""))
    if old_id and old_id != device_id:
        if os.environ.get('RESTORED_EXISTING','false').strip().lower()!='true':
            raise SystemExit("Admin Device ID differs during a first registration; refusing an unverified identity replacement.")
        temporary=metadata_path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
        temporary.replace(metadata_path)
        print(f"[UMN Admin] Repaired stale device metadata: {old_id} -> {device_id}.")
    elif metadata.get("identity") != "umn-admin":
        raise SystemExit("Saved Admin Tailscale identity metadata has an unexpected identity label.")
    else:
        metadata_path.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
        print(f"Restored the same Admin Tailscale device ID: {device_id}.")
else:
    metadata_path.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
    print(f"First Admin Tailscale registration verified: {device_id}.")
print("Persistent Admin Tailscale device identity verified.")
PY

echo "UMN_ADMIN_TAILSCALE_IP=$ADMIN_IP" >> "$GITHUB_ENV"
echo "UMN_ADMIN_TAILSCALE_RESTORED=$RESTORED_EXISTING" >> "$GITHUB_ENV"
echo "[UMN Admin] Persistent Tailscale node is ONLINE at $ADMIN_IP."
