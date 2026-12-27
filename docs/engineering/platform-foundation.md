# Operating the Jervis World control plane

The server discovers numbered routers F01 through F80 under
`src/openjarvis/server/batch*_f*_routes.py`. A missing feature module is
optional. A dependency missing inside an installed module, an invalid router
export, an invalid secret or a failed migration blocks startup. A build with
no installed features provides the UI shell without the feature API.

## Provision a deployment

1. Install the locked `server` or `desktop` extra. Use ASGI lifespan support.
   Set `OPENJARVIS_SIGNING_SECRET` from a secret manager with at least 32
   non-padding characters. Use independent credentials for the server,
   platform API keys and signing. Pin `OPENJARVIS_CORS_ORIGINS` to trusted
   web origins. Use TLS outside loopback.
2. Set `OPENJARVIS_PLATFORM_DB` to a private writable SQLite path on a
   persistent local volume. It defaults to
   `~/.openjarvis/jervis_world_platform.sqlite3`. Restrict the directory to
   the service user, including WAL and journal files. Use
   `SQLiteAuthRepository.create_api_key` with a trusted actor ID, tenant ID
   and explicit least-privilege roles. Return the raw key once through a
   secure channel. Use `revoke_api_key` on rotation.
3. With a configured server key, send it as the bearer credential. Supply
   the tenant credential in `X-API-Key` or supply `X-Session-Token` with
   `X-Tenant-Id` for an existing membership. A keyless server also accepts
   a platform bearer key directly. Duplicate or competing credentials fail.
   An API key always selects the tenant stored with that key. All feature
   routes require a reader. Mutations require at least a writer. Embedded
   ASGI hosts outside lifespan must supply the verified guard and a persistent
   database path. They use a request-scoped engine and the same quota table.
   Each handler must also enforce its operation's
   role and verify the resource owner before use.
4. For PostgreSQL set `DATABASE_URL` to a PostgreSQL URL with
   database name, authenticated role and verified TLS. An explicit SQLite
   URL is also supported. Without this variable the coordination tables use
   the platform file. A malformed URL or failed connection stops startup.
   All workers must share the same database. The auth guard and synchronous
   repositories using `feature_repository` share a pool of up to eight
   connections per process in addition to the async coordination engine.
   Provision credentials with `SQLiteAuthRepository()` in the same environment.
   Supplying a file path explicitly selects local storage. Check each feature
   for adoption before scaling out. Legacy repositories can still open local
   files. Switching URLs does not transfer credentials or state. Freeze writes,
   back up both stores, transfer and verify keys, memberships and feature rows
   before switching all workers. Restore the previous URL and snapshot together
   if revocation, isolation or row-count checks fail.

## State, retries and recovery

`app.state.platform_store` owns one async engine per worker. On startup,
`migrate()` records immutable revision digests in `jw_migrations` under a
PostgreSQL transaction advisory lock or SQLite immediate transaction.
The initial revision creates `jw_coordination` and its expiry index.
Supply only reviewed, single-statement DDL from code for later revisions.
Changed digests and failed statements roll back the transaction. Startup
prunes expired rows. Schedule `prune()` for long-running services.

The common route dependency consumes one token per request, including health
and aliases, from a bucket keyed by tenant and feature. Capacity is 60 with
two tokens per second. Wait for `Retry-After` on HTTP 429. Avoid retrying a
mutation with a new idempotency key after a network failure.

Call `once()` with a verified tenant, operation-specific feature key, request
key and canonicalizable JSON input. Include actor and resource scope where
results are private. Write through the callback's supplied connection and
return JSON. Replaying an identical request keeps the original deadline.
Different input raises a conflict. For external effects write an outbox row
in that transaction, then deduplicate delivery at the receiver.
`circuit_open()` records failures and recovery for a caller-selected scope.
Each provider adapter must opt into this API. A separate SQLite commit or
outbound call cannot be rolled back by the store.

Before upgrading, drain writers and take consistent backups of both stores
using database-native backup tools. Rehearse restoring them in isolation.
On failure keep traffic drained, roll back the application and restore the
matched backups if the new revision is incompatible. Verify membership,
revocation, replay keys, row counts and event offsets before resuming.
Do not edit migration digests to force a deployment.

## How to finish a feature branch

1. Merge the current foundation into the existing feature branch. Keep other
   features out of its diff. Identify the acceptance criteria in #15 or #16,
   the regression in #43, and the downstream integration in #105.
2. Reproduce the failure with an executable test. Use the public HTTP contract
   with a writer, a reader, and a different tenant. Verify what was committed
   after cancellation, conflict, rollback and replay. A response record does
   not prove that a provider, collector or external policy service ran.
3. For synchronous routes, use `feature_repository` and `database_for`. Lock
   a stable feature and tenant scope in `db.transaction(scope)` before reading
   the existing version or idempotency key. Keep all associated writes inside
   that transaction. Read with `db.transaction()`. Bind values through the
   driver. Never hold a transaction across an external call. Use a durable
   outbox or a reservation with explicit recovery for that boundary.
4. Add a test in `tests/core/test_platform_repositories/`. The
   `exercise_feature` fixture applies the checked-in DDL and starts two ASGI
   workers. Supply a valid request and a distinct payload for the same key.
   Assert a single creation, replay, conflict, independent tenant write,
   reader denial and immediate revocation. Inspect feature-specific state too.
   Test the existing database upgrade separately. New installs alone do not
   establish upgrade safety.
5. Run both database lanes below. For UI changes run `npm test`,
   `npx tsc --noEmit` and `npm run build` in `frontend`, then submit the
   actual form in a browser. Check error, retry, stream interruption and
   deep-link behavior. Exercise live providers only on approved endpoints.
6. Update the PR with the failing case, file links, exact commands, test
   counts and outstanding evidence. Include the head SHA for remote checks.
   Do not carry forward green results after a push. Follow the review rules
   in AGENTS.md. Leave the PR open if an acceptance criterion, required CI
   run or review is missing.

## Verify the installed scope

Run in a disposable checkout. Point `JW_TEST_DATABASE_URL` only at a disposable
PostgreSQL database for the second run of the store tests. Leave it unset
for the SQLite run.

```sh
uv sync --locked --extra dev --extra server
.venv/bin/python scripts/ci/run_pytest_json.py --output /tmp/core.json -- tests/core/test_platform_{auth,routes,store,database}.py tests/core/test_platform_repositories tests/server/test_auth_middleware.py tests/server/test_mcp_tools_cache.py tests/ci tests/security/test_dependency_audit_gate.py -q
node scripts/ci/verify-pr-evidence.mjs --test-report /tmp/core.json
.venv/bin/python scripts/ci/run_pytest_json.py --output /tmp/pg-report.json -- tests/core/test_platform_store.py tests/core/test_platform_database.py tests/core/test_platform_repositories
node scripts/ci/verify-pr-evidence.mjs --test-report /tmp/pg-report.json
```

With all 80 feature modules and their dependencies installed, run
`python scripts/ci/control_contract.py`. It uses isolated SQLite state and
requires all 80 lists to return a JSON collection to a reader and reject
both missing credentials independently. It fails on partial assemblies.
Run `python scripts/ci/control_smoke.py http://127.0.0.1:4173` with Playwright
and Chromium against the built frontend preview. The navigation rehearsal
covers 16 menu choices and deep links. Each downstream feature still needs
its own authenticated form submission, conflict and provider tests.

## Add a native control form

For the shared request editor, add a matching JSON contract under
`frontend/src/pages/contracts/`. Its filename is the feature code and its
fields are `create`, `update`, `instructions` and, for PATCH routes, `method`.
Use non-sensitive inputs. Keep versions out of the contract. The editor
binds the record version and reuses the key only for unchanged retries.
Use a dedicated form for features with more complex interaction.

After building the frontend, run
`.venv/bin/python scripts/ci/feature_request_smoke.py 03 04` with the numbers
of the features installed in your checkout. The test uses loopback only,
creates a temporary database and verifies creation, denial for a different
tenant, update and version read-back. The frontend workflow discovers all
installed contracts. The F01 form has its own stale-write and revocation
test. Keep the real provider and collector tests separate from UI evidence.

## Regressions to exercise before handoff

Run the same suite on the feature branch as on the foundation. The foundation
alone mounts no numbered routers. Installing one adds the database and signing
checks to application startup. A passing test without that router can miss an
actual startup failure. Include the server lifecycle tests in the first run.

1. For tests that need a live lifespan, issue a fresh signing secret and point
   the database at disposable storage. Scope these settings to the test.
   Keep the missing-secret rejection test. Do not relax the production guard.
2. Seed rows from the previous schema. Damage a later row in the disposable
   copy and check that an earlier write and the migration marker roll back
   together. Repair and restart twice. Compare request digests, versions and
   per-tenant clocks. See the inspection and routing upgrades in #23 and #30.
3. For chargeable operations, stop a worker after the claim. Exercise the
   recovery path from a second worker. A missing response can still mean
   a billable call. Preserve the claim until the outcome is known (#21, #24).
4. For failover, race two recovery attempts after cooldown. Check lease
   expiry, denial across tenants, late callbacks and charged usage (#79).
   Record the actual provider switch latency separately from decision time.
5. Bind browser tests to a loopback socket. Use the startup signal from
   `scripts/ci/control_server.py` before opening a page. A bound port alone
   does not establish that the application has accepted its first request.

Run the repository lint commands against the entire installed tree. The
hosted lint job stops at its security prerequisite if an audit fails.

```sh
.venv/bin/ruff check src/ tests/
.venv/bin/ruff format --check src/ tests/
.venv/bin/python -m pytest -q tests/server/test_mcp_tools_cache.py tests/core/test_platform_routes.py
```

Record which checks ran on the individual head, which ran after combining
features, and which need external infrastructure. Retain the first failing
test and link its corrected run. Keep the integration tracker open until each
provider and hardware claim has evidence for the intended deployment.
