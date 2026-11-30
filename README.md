# Ultimate Minecraft Network — Admin

Private control plane for UMN V1.0.

## Components

- **Admin Node** — persistent tagged Tailscale device, CoreDNS for `umn.internal`, central registry API, and authenticated private DASHBIRD Admin Dashboard. Its Tailscale device identity is restored across GitHub-hosted runner sessions; only its encrypted state is stored in this private repository. No public dashboard tunnel or public Gateway is started by the Admin repository.
- **Super Admin** — lists registered instances and revokes an instance.
- **Registry API** — verifies Tailscale peer tags, stores GitHub/run metadata, maintains heartbeats, and publishes internal DNS records.
- **Central data** — `database/instances.json`, `database/commands.json`, and `database/hosts.umn.internal`.

## Setup

1. Follow `docs/TAILSCALE-SETUP.md` once for the existing tailnet.
2. Start `.github/workflows/umn-admin-node.yml` once manually. The self-healing watchdog then chains new 340-minute sessions automatically.
3. Open `http://admin.umn.internal:8787/dashboard` over Tailscale and use the per-run password from the private Admin Node Actions log.
4. Configure each user repository to call the public reusable workflow described in `docs/REUSABLE-WORKFLOW.md`.
5. Use `.github/workflows/umn-super-admin.yml` to list or revoke registered instances.


## Dashboard and controls

The Admin Dashboard displays every registered instance with per-instance START and STOP controls. START persists a start command before dispatch, reuses an already-active Hosting workflow instead of creating duplicates, and delivers the command after a fresh runner registers. STOP gracefully stops Minecraft through the Tailscale agent or cancels the exact active Hosting workflow when the runner is disconnected. Runner connectivity is tracked separately from Minecraft server status and RESETTED policy state, so a connected agent is not mislabeled offline. Each instance has a live log console for Minecraft, UMN agent, dashboard, tunnel, and hosting-session output. The **Full Actions log** control downloads the complete GitHub job logs after the workflow finishes. Existing status, restart, server controls, and Minecraft console commands remain available for online instances.

See `docs/UMN-ADMIN-DASHBOARD.md` for access and security details.

## Runtime notes

- The Admin Node process is hosted on a temporary GitHub-hosted runner, not a permanent server. Its tagged Tailscale device identity is persistent: the device remains registered and appears offline when a runner session ends, then reconnects with the same device ID and Tailscale IP on the next session. Chained sessions consume GitHub Actions runner minutes continuously and remain subject to account quotas, billing limits, and GitHub availability.
- GitHub-hosted runners cannot keep one job alive forever. Each Admin session runs for up to 340 minutes; the watchdog immediately requests a replacement when a session completes and also checks every five minutes as a fallback. GitHub may delay scheduled events or queue dispatches, so a brief interruption is possible.
- The Admin dashboard password is generated for each session and printed in the private Actions log.
- Instance agents retry registration while their Minecraft workflow remains active.
- Heartbeat and command-poll activity is written locally on each request but persisted to GitHub on a throttled interval. A transient Git push failure is logged and retried later instead of generating an HTTP 500 on every poll.
- Reset All job progress is stored in the private registry and automatically resumed after an Admin workflow restart. The registration epoch is applied idempotently, so a resumed job does not repeatedly reset instance identities.
- A runner marked RESETTED cannot re-register from its old workflow run. A new workflow run is required; any old active run is checked against the reset timestamp before it is reused or cancelled.
- CoreDNS and the dashboard are available only while the Admin Node is online.
- Minecraft Hosting keeps its registered identity and retries the private Admin Tailscale connection while the Admin Node is offline; it resumes signed-policy synchronization when the peer returns.

## Security

- The Admin Node and Minecraft Hosting runners authenticate to Tailscale independently. Admin control traffic stays on the private tailnet.
- The API accepts only Tailscale peer addresses and verifies the peer's UMN tag.
- Dashboard login uses a random per-session password; command requests use CSRF protection. Dashboard HTTP traffic is carried only inside the encrypted Tailscale network; its session cookie is configured for this private HTTP endpoint.
- Instance control is carried over Tailscale. The local V1.19 control endpoint requires a separate per-run random token and loopback access.
- The private Admin repository owns the registry and credential records. Runner control uses the private Tailscale network; no public Gateway is exposed.
- Revoked instance IDs cannot re-register; a new workflow run receives a new instance ID.
- Admin and Minecraft Hosting Tailscale identity states are encrypted with AES-GCM and stored only in this private repository. Admin restores its own state before joining the tailnet; Hosting state is re-wrapped to a per-run RSA public key after validating GitHub Actions OIDC claims.
- The temporary Cloudflare HTTPS bootstrap tunnel exposes only `/get/tailscale-state/...` through a path-restricted relay. Missing or invalid OIDC authorization is rejected; the dashboard and general Admin API are not exposed through that tunnel.
- The encryption root is derived from the existing Admin GitHub App private key; no new secret or variable is required in Minecraft Hosting. Rotating that App key requires a planned state re-encryption before the old key is retired.


## Isolated Tailscale device sharing

The Admin Node can create a **single-use Tailscale device-share invitation** for one registered Minecraft Hosting runner. It identifies the device by the exact registered hostname, Tailscale IPv4 address, and `tag:umn-instance`; ambiguous or mismatched devices are rejected. The invitation URL is the official `https://login.tailscale.com/admin/invite/...` URL and is shown only in the authenticated private DASHBIRD dashboard.

Automatic sharing runs once per registration epoch (first registration and the first fresh registration after Reset All). Normal workflow reruns preserve the invitation. DASHBIRD also provides per-runner controls to retrieve the current invitation or revoke it and generate a replacement. No sharing credential is placed in the public Minecraft Hosting repository.

### Required private credential

Tailscale's device-invite creation endpoint does **not** accept OAuth client tokens. Configure a user-owned Tailscale API access key as the Actions secret `UMN_TS_USER_API_KEY` in the **private Admin repository only**. The key must belong to a Tailscale Owner, Admin, or IT admin. Do not put it in repository variables, source files, workflow logs, or the public Minecraft Hosting repository.

Tailscale API access keys have a maximum configured lifetime of 90 days and must be rotated before expiry. Until the secret is configured, runner registration continues normally, but automatic sharing remains pending and the dashboard share actions fail closed. No fallback to a broader tailnet invite or public tunnel is used.

Shared nodes are isolated to the individual device by Tailscale's node-sharing model. Tailscale's own access-control policy still governs which ports/services on that shared runner are reachable; keep the tailnet policy restrictive and do not grant shared users access to other runner tags.

## Validation artifact policy

Validation is temporary. Once a requested validation run has completed successfully, immediately remove all test-only workflow definitions, test source files and fixtures, test artifacts, and the associated GitHub Actions run records/logs. Do not retain a permanent CI test workflow or test suite in this repository. Production startup may perform syntax compilation of production modules only; it must not depend on deleted test files. Preserve production workflows, runtime data, and operational service logs.
