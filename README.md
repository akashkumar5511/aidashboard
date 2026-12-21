# UCO Bank Procurement Tracker

The repository includes an nginx frontend and a Node.js/TypeScript API intended
to connect to Oracle Database 26ai Free over TCPS using a mounted wallet.

## What is implemented

- Admin-invited application accounts, role checks, scrypt password hashes,
  database-backed sessions, CSRF/origin checks, and forced temporary-password change.
- Oracle-backed JSON record CRUD endpoints with optimistic versions and audit events.
- A server-side Anthropic proxy. It remains disabled unless an API key is configured.
- Read-only nginx and API containers, authenticated frontend routes, and health probes.
- GitHub Actions tests and builds/publishes separate frontend and API images to GHCR.

The UI still uses seeded demo data and its procurement-module state is **not yet
connected to the API**. The generic JSON storage is an integration foundation,
not an approved normalized procurement schema. Do not enter real procurement,
vendor, payment, or personal data until the UI data flows, approval controls,
audit requirements, retention, and Oracle schema have been reviewed by UCO Bank.

## Oracle setup

Never run the application as `SYSTEM` or `SYS`. Use the SYSTEM account only in
SQL Developer to provision the restricted `PROCUREMENT_APP` schema:

1. Rotate any SYSTEM password that has been shared in chat and use a newly
   generated password. Do not reuse it for the application.
2. Connect SQL Developer to the Free 26ai database as `SYSTEM` and run
   `db/provision-app-user.sql` as a script (F5). Enter a new app-user password
   at the hidden prompt.
3. Reconnect as `PROCUREMENT_APP` and run `db/schema.sql`.
4. Create a Kubernetes Secret named `oracle-wallet` containing the database
   wallet files (`tnsnames.ora`, `sqlnet.ora`, and wallet certificates).
5. Create `procurement-secrets` in the same namespace with keys
   `oracle-password`, `oracle-connect-string`, and `session-secret`.
   `oracle-wallet-password` and `anthropic-api-key` are optional. Set the
   connect-string value to the service alias from the wallet's `tnsnames.ora`.
   Generate `session-secret` with a cryptographically secure random generator
   and at least 32 characters. Use your cluster's approved secret-management
   path; do not commit Secret manifests or credentials.

No live database, wallet, endpoint, or connection alias is included in this
repository, so the Oracle connection and schema have not been tested against
your database.

## Create the first administrator

After the secrets and schema exist, build the API image and run its one-time
bootstrap command from a secured environment with the Oracle wallet and
`procurement-secrets` mounted. Set `BOOTSTRAP_ADMIN_EMAIL`,
`BOOTSTRAP_ADMIN_NAME`, and `BOOTSTRAP_ADMIN_PASSWORD` through protected
environment injection. The password must be at least 14 characters. Bootstrap
refuses to create another admin once one exists. Share passwords only through
an approved out-of-band channel.

## Kubernetes

The Kustomize deployment includes a frontend and API sidecar in each Pod, so
nginx can proxy to the API over localhost. It expects the two GHCR images and
the Kubernetes Secrets described above. Public Ingress is intentionally not
enabled. Configure a real DNS name, TLS, ingress class, network restrictions,
backups, and monitoring with your platform team before exposing the service.

```bash
kubectl apply -k k8s/
kubectl -n procurement-tracker get pods
kubectl -n procurement-tracker port-forward svc/procurement-tracker 8080:80
```

GitHub Actions runs tests and dependency audit before publishing
`ghcr.io/akashkumar5511/procurement-tracker` and
`ghcr.io/akashkumar5511/procurement-tracker-api`. It does not deploy to a
cluster; use your approved deployment process after reviewing the images.
