# UMN Tailscale setup

This is a one-time setup for the existing Tailscale tailnet. The Admin Node uses a Tailscale OAuth client stored as private GitHub Actions Secrets. Minecraft Hosting callers use GitHub Actions OIDC federation for their ephemeral Tailscale instance identity. Admin control traffic stays on the private tailnet; there is no public Gateway.

## 1. Admin OAuth client

In Tailscale Admin Console → Trust credentials → Credential → OAuth, create an OAuth client with writable Auth Keys and DNS scopes (or **All — Read & Write**, if that is how the existing client is configured). Its permitted tags must include `tag:umn-admin`, which is the tag requested by the Admin Node workflow. The DNS write permission lets the Admin workflow update split DNS through the Tailscale API.

Store both values in the private `Iustin-dev2014/Admin` repository under Settings → Secrets and variables → Actions → Secrets:

- `UMN_TS_ADMIN_CLIENT_ID` — OAuth Client ID
- `UMN_TS_ADMIN_CLIENT_SECRET` — OAuth Client Secret

Do not store either value in workflow YAML or the public Minecraft-Hosting repository. The Client Secret must never be printed in workflow logs.

## 2. Shared Minecraft instance identity

All Minecraft runs — including the manual Start workflow in the central repository — execute the same public reusable workflow. The manual workflow is only a thin dispatcher that calls the reusable workflow. This ensures every runner presents the same trusted `job_workflow_ref` claim to Tailscale.

Create one GitHub Actions OIDC federated identity in Tailscale:

- Issuer: `https://token.actions.githubusercontent.com`
- Subject pattern: `repo:*`
- Custom claim rule: `job_workflow_ref` must exactly equal:
  `Iustin-dev2014/Minecraft-Hosting/.github/workflows/hosting-V1.19-umn.yml@refs/heads/main`
- Tag: `tag:umn-instance`
- Scope: Auth Keys → Write (`auth_keys`)

This identity must only accept the approved reusable workflow. Do not remove the `job_workflow_ref` restriction or broaden the subject to trust arbitrary GitHub workflows.

Store the identity's public Client ID and Audience as **Actions Variables** in the private `Iustin-dev2014/Admin` repository:

- `UMN_TS_INSTANCE_CLIENT_ID`
- `UMN_TS_INSTANCE_AUDIENCE`

These are public identifiers, not credentials. The Admin workflow publishes them in `Minecraft-Hosting/umn-gateway.json`, alongside the policy verification public key. The file's name is historical: it no longer contains a Gateway URL, endpoint, or secret. The public reusable workflow reads the identifiers automatically, so forks do not need their own Tailscale secrets or variables.

Do not put the Admin OAuth Client Secret or policy-signing private key in the public discovery document.

The Audience normally has the form `api.tailscale.com/<client-id>`; use the exact Audience displayed by Tailscale.

## 3. Tailscale access policy

Merge the following rules into the existing tailnet policy. Do not replace the current policy; preserve its other users, groups, tags, and grants.

~~~hujson
{
  "tagOwners": {
    "tag:umn-admin": ["autogroup:admin"],
    "tag:umn-instance": ["autogroup:admin"]
  },
  "grants": [
    {
      "src": ["tag:umn-instance"],
      "dst": ["tag:umn-admin"],
      "ip": ["tcp:8787", "udp:53", "tcp:53"]
    },
    {
      "src": ["tag:umn-admin"],
      "dst": ["tag:umn-admin"],
      "ip": ["tcp:8787"]
    }
  ]
}
~~~

The registry API independently verifies the source peer's UMN tag. It first checks the local `tailscale status --json` peer map and falls back to `tailscale whois --json` if needed. The tailnet ACL remains the primary network access boundary.

## 4. Private DNS

CoreDNS is authoritative for `umn.internal` and serves:

- `admin.umn.internal`
- `api.umn.internal` (the private password-reset host)
- `<instance-id>.umn.internal` for registered Minecraft instances

The DNS server and Admin API/dashboard bind only to the Admin node's Tailscale IPv4 address. The Admin workflow clears any previous Tailscale Serve/Funnel configuration. The Admin repository does not start Cloudflare Quick Tunnel or expose a public Gateway. The separate Minecraft Hosting workflow retains its own Quick Tunnel for the Minecraft instance dashboard.

Minecraft agents discover the current Admin peer through Tailscale and configure split DNS for `~umn.internal` on their own runner.

### Personal PC or phone

The Admin workflow configures the tailnet's split-DNS entry automatically through the Tailscale API:

- It obtains a short-lived API token from the existing private OAuth client credentials.
- It PATCHes only the `umn.internal` mapping to the current Admin Tailscale IPv4. Other split-DNS domains are preserved.
- It reads the split-DNS configuration back and fails the setup step if the current Admin IP was not saved.

You do not need to manually replace the Nameserver after each Admin workflow start. Personal devices must still be connected to the same tailnet and configured to accept tailnet DNS settings.

**Important IP limitation:** `tailscale/github-action@v4` registers the GitHub-hosted runner as an ephemeral node. GitHub-hosted runners are recreated between workflow runs, so the Admin node's IP can change. Split DNS is updated automatically, but this does not make the IP itself permanent. A genuinely fixed Tailscale IP requires moving CoreDNS/Admin onto a persistent Tailscale machine whose identity and state survive workflow runs.

Tailnet policy must also permit the intended personal device/user to reach the Admin node on TCP 8787 and DNS on UDP/TCP 53.

## 5. Runtime behavior

- Manual Admin Node runs can remain active for up to 340 minutes.
- The UMN Auto-Start Watchdog can dispatch a replacement session while active Minecraft instances need the registry.
- Minecraft instances keep running and retry registration/heartbeat while their own workflow remains active.
- If Admin is offline, registration is deferred; a temporary Admin outage does not by itself require a Minecraft workflow restart.


## 6. UMN SSH Management

The Admin and each Minecraft Hosting Linux runner enable the Tailscale SSH server automatically with the command:

~~~bash
sudo tailscale set --operator="$USER" --accept-dns=false --ssh
~~~

DASHBIRD's SSH Management terminal opens a local root shell on the Admin runner or connects to an online Hosting runner using:

~~~bash
tailscale ssh root@<instance-id>
~~~

The Admin API verifies the exact registered Hosting device by matching its hostname, Tailscale IP, tag:umn-instance, and live Online state before opening a session. Offline, reset, revoked, or unregistered runners cannot be selected. Dashboard SSH sessions are tied to the authenticated DASHBIRD session and expire after 15 minutes of inactivity.

**Merge these additions into the existing tailnet policy; do not replace the policy or remove existing grants.** Add this network grant to the existing grants array:

~~~hujson
{
  "src": ["tag:umn-admin"],
  "dst": ["tag:umn-instance"],
  "ip": ["tcp:22"]
}
~~~

Add this SSH authorization rule to the existing top-level ssh array (create that array if it does not exist):

~~~hujson
{
  "action": "accept",
  "src": ["tag:umn-admin"],
  "dst": ["tag:umn-instance"],
  "users": ["root"]
}
~~~

This is a machine-to-machine tagged-node rule so Tailscale's SSH policy requires accept, not check. It grants root SSH only from the UMN Admin node to tagged Hosting nodes; it does not grant SSH from Hosting to Admin or between Hosting instances. The local Admin terminal runs as root through the runner's passwordless sudo and does not require an inbound network rule.

Tailscale SSH policy is separate from enabling the host with tailscale set --ssh: both the host opt-in and the network/SSH policy are required. The rules above intentionally grant only TCP/22 from tag:umn-admin to tag:umn-instance.
