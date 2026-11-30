# UMN policy-signing key setup

The private Admin Node signs short-lived UMN policy tokens that Minecraft Hosting agents verify with the public key published in `Minecraft-Hosting/umn-gateway.json`.

The Admin Node stays private on Tailscale; it does not start a Cloudflare Gateway or publish a temporary Admin URL. It uses short-lived GitHub App installation tokens for narrowly scoped cross-repository operations.

## Store the signing key

In `Iustin-dev2014/Admin` → Settings → Secrets and variables → Actions:

**Repository Secret**
- `UMN_GH_APP_PRIVATE_KEY` — the complete PEM private-key contents used by the Admin API for RS256 policy signing.

The Admin workflow reads `UMN_GH_APP_ID` from a repository variable and uses the private key both to sign RS256 policy tokens and to authenticate as the GitHub App for cross-repository operations.

Do not place the private key in workflow YAML, the public `Minecraft-Hosting` repository, `umn-gateway.json`, database files, or logs. Never print it.

## Public verification key

The matching public key is published in `Minecraft-Hosting/umn-gateway.json` as `policy_public_key`. The Hosting runner uses it to verify the signature of every fresh Admin policy before accepting commands or continuing under Admin control.

The public key is not secret. The private key must remain only in the private Admin repository's Actions Secrets.

## GitHub App permissions

The existing GitHub App is used by the private Admin Node for cross-repository operations. Keep its private key in the Admin repository secret `UMN_GH_APP_PRIVATE_KEY` and its numeric App ID in the `UMN_GH_APP_ID` repository variable.

Install the App on `Iustin-dev2014/Minecraft-Hosting` and grant:
- **Contents: read and write** — Admin publishes the public `umn-gateway.json` discovery document at every Admin startup.
- **Actions: read and write** — DASHBIRD dispatches and monitors workflows for registered Minecraft Hosting repositories.

The Admin workflow requests short-lived installation tokens limited to the target repository and the required permission. It verifies the published discovery document by reading it back from the public raw URL. The document contains only the Tailscale federated Client ID/Audience and the policy verification public key; it never contains OAuth client secrets or the policy-signing private key.

The Admin workflow's built-in `GITHUB_TOKEN` remains scoped to the private Admin repository and is used only for the private registry and credential records. Forks do not need the Admin repository's private key or GitHub App credentials.
