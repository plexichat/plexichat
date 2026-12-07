# Account-purge residue check

`python main.py self-test --purge-residue` is an opt-in self-test that proves an admin force-purge erases everything an account owned, not just its `auth_users` row. It purges a disposable account through the same HTTP endpoint an operator uses, then reads the database and the object store back.

Deleting only the account row used to leave servers, channels, conversations and uploaded media behind, owned by a user id that no longer existed: nobody could administer or erase them. `src/core/erasure.py` is the single cleanup implementation shared by the account reaper, the self-test cleanup service and the admin force-purge path. This check makes a regression in that cascade fail loudly instead of letting the next run's pre-test cleanup quietly sweep the evidence away.

## Before you run it

- **Run it where the data lives.** The CLI boots the server itself on `127.0.0.1`; it never targets a remote deployment. `--base-url` is only accepted together with `--status`, so it cannot be combined with this check.
- **Use a writable config and data directory.** Startup auto-detects the user config (`$XDG_CONFIG_HOME/plexichat/config.yaml`, or legacy `~/.plexichat/config/config.yaml`), then `/etc/plexichat/config.yaml`, then `./config/config.yaml`; pass the global `--config PATH` before the subcommand to select another file. The media backend must accept a test upload.
- **No fixtures to prepare.** The runner creates its own admin identity, gives it a wildcard (`*`) grant that covers `users.force_purge`, and seeds the distinct co-approver admins the approval gate requires (see `src/core/selftest/runner.py` and `src/core/selftest/services/setup/`). On a single-admin install the route's `single_admin_bypass` may satisfy the gate instead.
- **It deletes an account**, so it is deliberately absent from the default `python main.py self-test` run. Nothing in the commit pipeline infers it from a normal self-test.

## Run the check

From the repository root, global flags go before the subcommand:

```bash
python main.py self-test --purge-residue
```

If another self-test is already using the default port (`8000`):

```bash
python main.py --port 8100 self-test --purge-residue
```

The command exits `0` when every assertion passes and `1` when any assertion fails, when the port is already in use, or when the server does not become healthy within the 20-second readiness wait. It cannot be combined with `--status`; doing so fails before startup:

```text
[ERROR] --purge-residue cannot be combined with --status
```

## What the run does

1. **Boots a local server.** `handle_selftest` (`src/cli/selftest.py`) binds the app to `127.0.0.1:<port>`, sets `PLEXICHAT_SELF_TEST=1`, and waits for `/health` to answer before running anything.
2. **Cleans and sets up.** `SelfTestRunner.run_purge_residue` runs the scoped pre-test cleanup, creates and logs in the test admin, grants admin permissions and roles, and seeds the co-approver admins for the force-purge ceremony. The ordinary endpoint sweep is skipped, so this run pays only for the check.
3. **Seeds a disposable account.** It registers `selftest_purge_<tag>` through the in-process registration path (bypassing the reserved `selftest` prefix check and the per-IP registration throttle), then logs in over HTTP like a client.
4. **Gives it a footprint.** The account creates a server, a text channel in that server, a message, a text attachment, and a DM with the test admin. The attachment's object is verified to exist in storage *before* the purge; otherwise its removal could not be proved.
5. **Purges it.** The runner first executes the real multi-admin approval ceremony for `users.force_purge`, then calls `POST /api/v1/admin/users/{user_id}/force-purge`. A single-admin install may legitimately pass through `single_admin_bypass` instead of a ceremony.
6. **Reads the state back.** Seven result labels cover setup, seeding, the storage precondition, the HTTP purge, database residue, stored objects, and the shared DM.
7. **Cleans up.** Sessions are closed, and a `finally` block force-purges the fixture account if it survived a failed run, then deletes the DM the check created.

The control flow lives in `src/core/selftest/runner.py` (`run_purge_residue`) and `src/core/selftest/services/endpoints/admin/deletion.py` (`test_purge_residue`).

## Assertions

Each assertion is recorded as a result label in the self-test report. A failing label is printed under `Failed endpoint checks:` with an `Error:` line carrying the detail.

| Label | Passes when | What a failure means |
| --- | --- | --- |
| `purge_residue_setup` | An admin session, a test admin id, the database handle and the auth module are all available. | The check could not authenticate as an admin or reach the database; nothing was purged. |
| `purge_residue_seed` | The account registered, logged in, and created its server, channel, upload and DM. | Detail is `could not create: <list>`; a fixture could not be seeded, so later assertions would prove nothing. |
| `purge_residue_storage_object_present` | The seeded upload's object exists in the configured storage backend before the purge. | The upload never reached storage, so the removal check would be vacuous. |
| `purge_residue_force_purge` | The admin endpoint answered `2xx`. | The approval gate or the purge route rejected the request (the response body is recorded). |
| `purge_residue_left_no_rows` | No rows remain for the account in `auth_users`, `srv_servers`, `srv_channels`, `auth_sessions`, `srv_members`, `msg_participants` or `media_files`, and no conversation it alone participated in survives without a participant. | The `Error:` line is a JSON object of leftover table names to counts or ids, plus `orphaned_conversations`. |
| `purge_residue_left_no_stored_objects` | Every object proved present before the purge is gone from storage. | Either objects survived (`Error:` lists their paths) or the media module was unavailable, so storage state could not be checked. |
| `purge_residue_spares_shared_dm` | The admin can still read messages in the DM shared with the surviving account. | The purge over-deleted a conversation that belonged to a remaining participant. |

Example failure output:

```text
Failed endpoint checks:
  - GET    purge_residue_left_no_rows (Status: 200)
    Error: {"srv_servers": 374236208856961024, "srv_channels": 374236208894709760, "media_files": 1}
See detailed logs above or in latest.log
```

## Why the pre-run sweep matters

`pre_test_cleanup()` removes only rows owned by `selftest_%` accounts, then calls `sweep_orphans()` from `src/core/erasure.py`, which removes residue whose owning account no longer exists (left by older releases or a crash mid-purge). If the check relied on leftovers still being present at the start of the next run, that sweep would erase them and the next run would still be green. This is why the check asserts immediately after the purge rather than deferring the verdict.

## Continuous integration

In the committed tree, no CI job runs this check. `.ci/pipeline.yml` defines `test:self_test` with `python main.py self-test`, and `.github/workflows/pr-checks.yml` runs the same default command; `.gitlab-ci.yml` only includes those pipelines and the supply-chain gates. To make the residue check a deliberate gate, add a separate job with its own port:

```yaml
test:purge_residue:
  stage: test
  script:
    - python main.py --port 8100 self-test --purge-residue
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
```

Keep it separate from the default self-test: it deletes an account and must never be inferred from an ordinary run.

## Troubleshoot

- **`Port <n> is already in use`** — another self-test or server owns the port. Pass a different global `--port` (for example `--port 8100`) before the subcommand.
- **`purge_residue_seed` with `could not create: ...`** — one of the server, channel, upload or DM calls failed. Check the API logs for the failing request; no residue assertions run in this case.
- **`purge_residue_storage_object_present` fails** — the media backend did not store the seeded attachment. Fix media configuration and writability before treating a later storage failure as an erasure bug.
- **`purge_residue_force_purge` returns `403`** — the approval gate rejected the purge. Confirm the co-approver admins were seeded (or that `single_admin_bypass` applies for a single-admin install).
- **`purge_residue_left_no_stored_objects` reports `media module unavailable`** — the storage backend could not be queried; the check fails closed instead of assuming success.
- **`purge_residue_spares_shared_dm` fails** — the purge removed a conversation still used by the surviving admin, which is an over-deletion bug.

## Related documentation

- [User management](user-management.md) — account deletion, grace periods and force purge.
- [Data export (DSAR)](data-export.md) — the other half of the erasure story: what an account can take with it.
- [CLI overview](../cli/overview.md) — `self-test` and its flags.
