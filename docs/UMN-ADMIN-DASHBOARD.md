# UMN Admin Dashboard V1.0

The Admin Node serves the central dashboard privately at `http://admin.umn.internal:8787/dashboard` over Tailscale. The Admin repository does not start Cloudflare Quick Tunnel, a public tunnel, or a public Gateway.

## What it shows

- Total registered UMN instances.
- Live runner count, based on a non-revoked instance heartbeat received in the last 90 seconds. This is runner/agent liveness, independent of whether the Minecraft server process is running.
- Offline instances, repository, private DNS name, Minecraft address, software/version, and last heartbeat.
- Recent command queue and command results.
- A link to each instance's own V1.19 owner dashboard when its separate Minecraft Hosting Quick Tunnel URL has been published.

## Controls

For a registered runner, the dashboard can queue commands even when the Minecraft server itself is stopped:

- **Status** — asks the instance for its Minecraft process state.
- **Restart** — gracefully stops and starts the Minecraft server.
- **Stop server** — stops the Minecraft server but leaves the hosting runner available.
- **End session** — stops the server and ends the GitHub-hosted Minecraft runner session.
- **Lock / Unlock** — applies or clears the Master Admin lock policy.
- **Reset password** — creates a single-use Owner password reset link for the selected Minecraft runner. The link expires after 30 minutes and requires the owner to confirm the exact runner ID and enter the new password twice.
- **Revoke** — revokes the instance ID and causes its agent to stop the Minecraft session when it next receives the authoritative policy.
- **Console command** — sends a single-line Minecraft console command.
- **Reset all runner registrations + state** — clears the central runner registry, queued commands, and lock states. Each Minecraft runner must register again.

The command path is dashboard → Admin API → private Tailscale → V1.19 instance agent → local dashboard control endpoint. The local endpoint requires a per-run random control token and only accepts loopback requests.

## Access and password behavior

1. Start the UMN Admin Node workflow, or let the Auto-Start Watchdog start it.
2. Connect your phone or PC to the same Tailscale tailnet as the `umn-admin` node.
3. Open `http://admin.umn.internal:8787/dashboard` (or `http://<Admin-Tailscale-IP>:8787/dashboard` if split DNS is not configured yet).
4. Use the per-run password printed in the private Admin Node Actions log.

The **Admin dashboard password** is generated randomly for each Admin session, printed in that session's private Actions log, and not stored in the repository or database. It changes whenever a new Admin session starts. The Admin password is not the Minecraft Owner password.

The **Minecraft Owner password** is separate from the Admin session password. The private Admin repository stores only the Owner password hash for recovery/synchronization; the public Minecraft-Hosting Actions logs do not print the plaintext Owner password. The first-run Owner account is initialized from the private `UMN_OWNER_PASSWORD` Actions secret. After the Owner record exists, use the dashboard's **Reset password** action to create a one-time recovery link and set a custom Minecraft password. This action does not change the Admin dashboard password.

**Keep both passwords private.** The Admin dashboard is reachable only through Tailscale. The separate Minecraft instance dashboard may use its own Cloudflare Quick Tunnel; that tunnel does not expose the central Admin dashboard or registry API.

## Important limits

- The Admin Node and dashboard are temporary GitHub-hosted runner services, not a permanent 24/7 host. Automatic restarts keep sessions rolling while Minecraft runners are active, but this is not a zero-downtime guarantee.
- Runner liveness expires after 90 seconds without a heartbeat. Commands are delivered by the instance agent's background poller.
- The dashboard is separate from each Minecraft instance's own owner dashboard and tunnel.
- GitHub Actions sessions consume Actions minutes and may incur billing or exhaust included quotas.
