# Connect a repository to UMN

The supported integration is to call the public reusable workflow. Do not copy the workflow file into another repository: the Tailscale federated identity validates the exact GitHub OIDC `job_workflow_ref` so it can identify the approved central workflow.

## Caller workflow example

Create `.github/workflows/minecraft.yml` in your repository:

~~~yaml
name: My Minecraft Server

on:
  workflow_dispatch:

permissions:
  contents: write
  id-token: write

jobs:
  minecraft:
    uses: Iustin-dev2014/Minecraft-Hosting/.github/workflows/hosting-V1.19-umn.yml@main
    with:
      session_minutes: '300'
      java_version: '21'
~~~

- `id-token: write` lets the approved reusable workflow authenticate its ephemeral runner to Tailscale.
- `contents: write` is used by the hosting workflow's repository persistence features.
- The caller does not need the Admin repository's `GITHUB_TOKEN`, private signing key, or GitHub App credentials.

## Required tailnet setup

1. Allow the public reusable workflow in the repository's Actions settings.
2. Grant `id-token: write` in the caller workflow.
3. Configure the Tailscale ACL to allow `tag:umn-instance` to reach `tag:umn-admin` on TCP 8787 and DNS TCP/UDP 53.

Do not create `UMN_TS_INSTANCE_CLIENT_ID` or `UMN_TS_INSTANCE_AUDIENCE` in caller repositories. The private Admin repository stores these public identifiers once. The Admin workflow publishes them, together with the policy verification public key, in the public `Minecraft-Hosting/umn-gateway.json` discovery document. Despite the legacy filename, this document contains no Gateway URL or secret.

The central reusable workflow reads that discovery document and uses the Tailscale Client ID/Audience to join the private tailnet as `tag:umn-instance`. It discovers the live Admin peer through Tailscale and talks directly to the Admin API over TCP 8787. There is no public Admin Gateway or Cloudflare tunnel in this path.

## What the registration agent records

The run logs identify the GitHub owner/login and ID, actor/login and ID, repository and repository ID, workflow, run ID/attempt, ref, commit SHA, Java version, and generated UMN instance ID.

The agent joins Tailscale, discovers the current Admin peer, and attempts registration. If Admin is offline, the Minecraft workflow keeps retrying while the session remains active. It resumes heartbeat and signed-policy synchronization when Admin returns.

## Important limits

- A GitHub-hosted runner is temporary. An instance disappears when its workflow session ends.
- The Admin Node is temporary and uses chained sessions with a scheduled fallback. This is self-healing but not a zero-downtime guarantee.
- The private DNS zone and central Admin Dashboard are available only while Admin Node and CoreDNS are running.
- Each Minecraft instance's own dashboard Quick Tunnel is separate from the private Admin service.
- Continuous Actions sessions consume GitHub Actions minutes and may incur billing or exhaust included quotas.
