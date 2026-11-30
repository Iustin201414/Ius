#!/usr/bin/env bash
set -euo pipefail

STATUS_FILE="runtime/admin-tailscale-status.json"
mkdir -p runtime database

tailscale status --json > "$STATUS_FILE"
python3 - "$STATUS_FILE" "${UMN_ADMIN_TAILSCALE_RESTORED:-false}" <<'PY'
import json, sys
from pathlib import Path

data=json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
self_data=data.get("Self") or {}
backend=str(data.get("BackendState", ""))
device_id=str(self_data.get("ID", ""))
hostname=str(self_data.get("HostName", ""))
tags=set(self_data.get("Tags") or [])
ips=[str(x) for x in (self_data.get("TailscaleIPs") or [])]
online=self_data.get("Online")
if backend.lower() != "running":
    raise SystemExit(f"Admin Tailscale backend is not Running (state={backend!r}).")
if not device_id:
    raise SystemExit("Tailscale did not report an Admin device ID; device registration cannot be confirmed.")
if "tag:umn-admin" not in tags:
    raise SystemExit(f"Admin device {device_id} exists but is missing tag:umn-admin.")
if not ips:
    raise SystemExit(f"Admin device {device_id} is connected but has no Tailscale IP.")
if online is False:
    raise SystemExit(f"Admin device {device_id} is registered but Tailscale reports it offline.")

metadata_path=Path("database/admin-tailscale-device.json")
if metadata_path.exists():
    previous=json.loads(metadata_path.read_text(encoding="utf-8"))
    old_id=str(previous.get("device_id", ""))
    if old_id and old_id != device_id:
        raise SystemExit(f"Persistent Admin device identity changed unexpectedly (saved={old_id}, current={device_id}).")

restored=sys.argv[2].strip().lower()=="true"
print("============================================================")
print("UMN ADMIN TAILSCALE DEVICE VERIFICATION: SUCCESS")
print(f"Registration : {'EXISTING DEVICE RESTORED' if restored else 'FIRST DEVICE CREATED'}")
print(f"Device ID    : {device_id}")
print(f"Hostname     : {hostname}")
print(f"Tailscale IP : {', '.join(ips)}")
print(f"Tag          : tag:umn-admin")
print(f"Backend      : {backend}")
print(f"Online       : {online if online is not None else 'confirmed by active local backend'}")
print("The Admin device exists in the tailnet and is online.")
hosting_peers=[
    peer for peer in (data.get("Peer") or {}).values()
    if str(peer.get("HostName","")).split(".")[0]=="umn-1473573546"
]
if hosting_peers:
    peer=hosting_peers[0]
    peer_ips=[str(x) for x in (peer.get("TailscaleIPs") or [])]
    peer_id=str(peer.get("ID","unknown"))
    peer_online=bool(peer.get("Online",False))
    print(f"Minecraft Hosting device: EXISTING / {'ONLINE' if peer_online else 'OFFLINE'}")
    print(f"Hosting Device ID       : {peer_id}")
    print(f"Hosting Tailscale IP    : {', '.join(peer_ips) if peer_ips else 'not reported'}")
else:
    print("Minecraft Hosting device: NOT PRESENT in the current tailnet peer list.")
print("============================================================")
PY
