# UMN Owner Domains and Internal Mail Architecture

## Private Minecraft domains

The Owner Dashboard's **Choose a domain** page submits the requested label to the Hosting runner's local API. The Hosting backend forwards the request over Tailscale to the Admin API; the browser never contacts the Admin API directly.

Admin is the sole authority for the namespace:

- database/domains.json is the private central assignment registry.
- Admin checks the registered instance ID, the source Tailscale IP, the tag:umn-instance identity, and the registered owner account ID.
- Labels are restricted to one DNS label (1–63 lowercase letters, digits and internal hyphens).
- A label can belong to only one instance. Reapplying a label for the same instance updates that instance's assignment.
- Admin signs each assignment with the private UMN signing key. The Owner backend verifies the RS256 signature against runtime/umn-policy-public.pem and checks the instance, repository, owner and FQDN claims before returning the result to the browser.
- CoreDNS reads database/hosts.umn.internal and reloads it every five seconds. Active custom names resolve to the registered Hosting node's Tailscale IPv4 address.

The assigned name is label.mc.umn.internal. It is a private namespace, not a public Internet domain. Devices must have a resolver configured for the UMN zone. Tailscale device sharing does not automatically copy the source tailnet's custom DNS settings to the recipient; users on a different tailnet may need to use the shared node's Tailscale MagicDNS FQDN or private IP, unless their resolver is configured separately.

The public Minecraft game relay is not used. Java traffic uses the instance's Tailscale address on TCP 25565. Bedrock uses the instance's Tailscale address on TCP and UDP 19132.

## Internal UMN Mail — PostgreSQL persistence foundation

The Admin workflow now provisions a PostgreSQL database named stalwart on loopback only (127.0.0.1 and ::1). It creates a restricted stalwart database role with a fresh random password on every Admin runner session. The connection string is passed to later workflow steps through the runner environment and is not committed to Git.

The Admin workflow restores the latest snapshot from the private mail-backups branch before starting the Admin services. Snapshot format v2 encrypts a single archive containing both the PostgreSQL dump and Stalwart's external `config.json` (when present), then schedules another snapshot every 120 seconds while the Admin runner remains alive. The restore path verifies the signed manifest, decrypts the archive, validates the configuration hash and restores the configuration file atomically only after PostgreSQL restore succeeds. Format v1 database-only snapshots remain readable for migration.

Each snapshot uses pg_dump custom format with compression, then:

- Encrypts the database using AES-256-GCM.
- Wraps the random data key using RSA-OAEP with SHA-256 and the existing private Admin GitHub App RSA key.
- Signs the manifest, wrapped key and encrypted payload using RSA-PSS with SHA-256.
- Verifies hashes and the signature before any restore; a bad signature or corrupt snapshot stops startup rather than silently creating a blank database.
- Publishes only to the dedicated private mail-backups branch, using a fresh orphan commit so that the active branch points to the latest full snapshot instead of accumulating every two-minute copy in normal branch history. The Admin source branch is never force-pushed.

The workflow's runner is temporary. On the next Admin session, the database is reconstructed from the latest verified snapshot. The expected recovery-point interval is approximately two minutes when snapshots succeed; it is not a guarantee against a failed upload or GitHub outage.

**Repository backup size constraint:** encrypted payloads are capped at 90 MiB to stay below GitHub's 100 MB single-object limit. If the mail database outgrows this, the backup destination must move to durable object storage; Git is not a scalable mail archive. GitHub itself recommends keeping generated binary data outside repositories. See https://docs.github.com/en/repositories/creating-and-managing-repositories/repository-limits.

The PostgreSQL and encrypted-configuration backup path is the persistence foundation. It does not by itself make mailboxes operational: Stalwart must be installed, bootstrapped against this PostgreSQL database, and its SMTP submission, IMAP and HTTPS listeners restricted to Tailscale. Public SMTP delivery is intentionally out of scope for the private UMN network; do not expose port 25 or configure public MX delivery. Owner mailbox creation and credential issuance must remain disabled until live protocol and restart/restore tests pass.

The existing GitHub App RSA private key is also the backup decryption key. Keep it private and retain it across key rotation until old snapshots have been re-encrypted with a replacement key.

