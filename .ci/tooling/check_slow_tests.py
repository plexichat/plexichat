#!/usr/bin/env python3
"""Fail CI when any pytest test exceeds a duration threshold.

Reads the JUnit XML report produced by ``pytest --junitxml=...`` (the report
pytest emits for ``test:pytest`` in ``.gitlab-ci.yml``) and exits non-zero if
any testcase took longer than ``--threshold`` seconds, listing every offender
with its measured duration so the pipeline log is actionable.

When ``--metrics-out`` is given, a per-job metrics JSON array is written next
to the gate verdict. ``.ci/tooling/trend_publish.py`` merges those snapshots into
a ``ci-metrics`` branch history and renders an HTML trend report, so per-job
test durations are tracked across pipelines and regressions show over time.

When ``--suggest-out`` is given, the registry entries the run justifies are
written next to it: a registered test measured within
:data:`SUGGEST_TRIGGER_FRACTION` of its budget gets the budget its duration
calls for, with headroom, ready to paste into ``SLOW_TEST_BUDGETS``. Unregistered
tests are not proposed -- their threshold is already scaled by the run's load
factor, and a single measurement cannot say whether they are expensive or merely
queued. Nothing is applied automatically (a budget is a statement about the
test, and the run that proposes it is worth reading), but every pipeline --
release runs included -- now re-derives the registry instead of leaving a test
at 90% of a budget nobody revisits until it reds.

A ``--job`` may carry a ceiling of its own, ``--job NAME=SECONDS``, the way the
client repository's gate does. The database-backed suite is why: it drives real
Postgres and Valkey with multi-worker simulations whose cost is wall-clock
(worker restarts, TTL waits) rather than CPU, so its heaviest test measured
4.01s with the box idle against a 5s default a loaded runner would cross. A
per-test budget still takes precedence over the job's ceiling.

A wall clock also measures the *runner*, and this one is shared with the other
repository's pipeline. When both pushed at once (pipelines #2070 and #2071), the
import sweeps that take 2.7s and 1.9s on an idle box took 22.5s and 15.2s, and
three 2.5s tests crossed 5s -- five false reds from the queue, not from the
code. The samples carry the core count next to the load (``nproc`` in the test
jobs), so the ratio below is per-core and stays right if the runner is resized:
it reported 4 cores for the #2070 measurements and 8 by #2086. The verdict stays the wall clock, though: how long a test takes
is what the gate is for, and how much CPU it burned is never a pass/fail
criterion -- a test that uses every core it can get is fast or slow on its
duration, not on its appetite. What the queue cost is measured separately, as
the box's 1-minute load average while the suite ran (``--load-log``), and a
job's ceiling is scaled by it: see :func:`load_room_factor`. An idle box
reports load 1 and every budget is the one registered in
``SLOW_TEST_BUDGETS``; a box carrying another pipeline's work scales the
ceiling by the queue it was under, capped at ``MAX_LOAD_FACTOR`` so a
permanently loaded runner cannot hide a regression.

The gate judges reports, so a report it cannot measure is refused rather than
read as fast. A testcase whose ``time`` is missing or unparsable is not a
testcase that took 0 seconds -- it is a testcase whose duration nobody knows,
and the only honest verdict on it is exit 2. The same goes for a report with no
testcases at all: ``OK: no test exceeded its budget`` over an empty report is a
green light nobody earned. A skipped testcase is the one exception -- it did not
run, so it has no duration to report, and pytest writes no ``<skipped>`` child
for a test that ran. A report made up *entirely* of them is refused too: it is
not empty, but a suite where every test skipped (a missing service, a platform
guard, a worker that never started) has still measured nothing. An xfail is not
that case -- pytest marks it ``<skipped type="pytest.xfail">`` although the test
executed -- so it counts as a test that ran.

The invocation has to mean what it says, too: a ``--threshold`` that is not a
finite, non-negative number of seconds is a usage error rather than a ceiling.
``nan`` is the reason -- every comparison against it is false, so a run that
names it would pass a report containing a 15-minute test -- and ``inf`` is the
same hole spelled differently. An empty ``--metrics-out`` is refused as well:
it is falsy, so the file was silently never written and the trend stage read a
missing artifact instead of the run's metrics.

``--job`` and ``--load-log`` are paired with the reports positionally, so a
surplus entry is a usage error (exit 2) rather than a silently dropped ceiling
or sample. A short list is still allowed: the reports after it fall back to
``CI_JOB_NAME``/``--threshold``, which is how a locally assembled report set is
judged.

Usage::

    python .ci/tooling/check_slow_tests.py test-results.xml test-results-db.xml \\
        --threshold 5.0 --job test:pytest --job test:database_backends=15 \\
        --metrics-out test-durations.json

The core logic operates on an ``ElementTree`` root so it can be unit-tested
in memory without touching the filesystem.
"""

import argparse
import json
import math
import os
import sys

try:
    from defusedxml import ElementTree as ET
except ImportError:
    # ``performance:no_slow_tests`` runs on a bare interpreter with no
    # dependency install (see .gitlab-ci.yml), so fall back to the stdlib
    # parser there. The report is produced by our own ``test:pytest`` job and
    # :func:`_parse_report` refuses DTD/entity declarations outright, so the
    # unhardened parser never sees the entity-expansion payloads defusedxml
    # guards against.
    from xml.etree import ElementTree as ET

from datetime import datetime, timezone
from xml.etree.ElementTree import Element
from typing import Dict, List, Optional, Tuple

DEFAULT_THRESHOLD_SECONDS = 5.0

# How far a busy box may scale a ceiling (see :func:`load_room_factor`).
# ``MAX_LOAD_FACTOR`` bounds the allowance a run's load samples can buy: at the
# cap a test still has to take four times its registered budget to fail, so a
# permanently loaded runner cannot hide a regression, while a box running two
# pipelines at once -- the load of 2 per core that redded #2070 -- is covered.
MAX_LOAD_FACTOR = 4.0

# Per-test budgets for the two cold, full-tree import sweeps in
# ``test_module_import_safety.py``. Each spawns a throwaway interpreter that
# discovers and imports every module in the production tree, with bytecode
# writing disabled in CI (``PYTHONDONTWRITEBYTECODE: "1"`` in
# ``.gitlab-ci.yml``): 900+ modules compiled and executed on every run. Measured
# on the 4-core build box they take 2.7s and 1.9s with the machine to
# themselves, 7.7s and 3.9s with every core oversubscribed 2x -- the load this
# repository's own ``test:timing_under_load`` job calls deliberately
# oversubscribed -- and 15.7s and 6.9s at 3x. A flat 5s ceiling there gates the
# runner rather than the code, and the box is shared with other tenants, so the
# ceiling is a budget per sweep instead. A genuinely slower regression still
# trips: a sweep that doubles in cost crosses its budget with nothing else
# running (see the reasons below for the measured numbers).
#
# The budget is what the sweep costs, not what the worst queue cost: the load
# scaling below raises the ceiling a sweep is held to by the load its job
# measured, so 15.7s on a box at 3x is judged against a 3x budget (30s) rather
# than the idle 10s. That is what keeps the budget meaningful on a runner shared
# with another repository's pipeline, and why these entries can stay at the cost
# of the work instead of climbing to cover the worst queue. The client
# repository's gate scales the same way, from the same ``/proc/loadavg``
# samples.
#
# The registry is enforced against the report: an entry whose test id does not
# appear in any report fails the run (see ``main``), so an exemption can never
# silently rot after a rename. This mirrors the enforced-registry convention
# used by ``.ci/tooling/license_audit.py`` and
# ``src/tests/unit/test_intentional_sleep_sites.py``.
# ``test_openapi_snowflake_ids`` used to be the other kind of offender: it
# rebuilt the app and its whole document for each of its eight read-only checks,
# 5.0s-6.8s apiece on pipeline #2046's runner and the reason six tests redded
# ``performance:no_slow_tests`` there. It now builds the document once and the
# checks cost hundredths of a second, but that one build is the whole API's
# OpenAPI document (537 operations over 421 component schemas) and cannot be made
# cheap by ordering the fixtures differently -- so it is a named test with a
# budget, and the module's six assertions run free behind it.
SLOW_TEST_BUDGETS: Dict[str, Tuple[float, str]] = {
    # The whole-tree static audits. Their cost is the repository, not the code
    # under test: each one walks src/ (about 1,200 modules), reads and parses
    # every file with ``ast``, and the three in test_security_d2 each build the
    # inventory from scratch. Measured at -n0 on the build box (idle): 17.52s,
    # 16.38s, 15.25s. In pipeline #2691/#2692, which shared the box at a load
    # of 45 on 8 cores, they measured 57.75s/50.94s/39.02s -- past the 20s
    # ceiling the 4x load factor allows. The branch-scoped resource groups now
    # stop two pipelines of one branch from overlapping; these budgets price the
    # sweep itself, and the first two entries in test_sec3 below the same way.
    "src.tests.unit.test_security_d2_outbound_sinks.TestStaticSinkAudit::test_every_http_sink_is_gated_or_explicitly_operator_scoped": (
        25.0,
        "AST sweep of every module under src: 17.52s idle, 57.75s at 5.7x load (#2691)",
    ),
    "src.tests.unit.test_security_d2_outbound_sinks.TestStaticSinkAudit::test_operator_sink_allowlist_has_no_stale_entries": (
        25.0,
        "second full-tree AST sweep in the same class: 15.25s idle, 50.94s at 5.7x load (#2691)",
    ),
    # The a24x audit of #2935 (green) found six of these sweeps running past
    # their own budget and passing only because the runner's 2.81 load factor
    # widened the ceiling. That is the gate reading the box, not a regression,
    # but it leaves no margin: on a quieter run the factor drops and the same
    # sweep is judged against a budget it already exceeds. Each budget below is
    # the loaded cost #2935 measured with headroom.
    "src.tests.unit.test_security_d2_outbound_sinks.TestStaticSinkAudit::test_sink_discovery_is_not_vacuous": (
        45.0,
        "third full-tree AST sweep in the same class: 16.38s idle, 39.02s at 5.7x "
        "load (#2691), 37.56s at a 2.81 load factor (#2935)",
    ),
    "src.tests.unit.test_sec3_outbound_gate::test_every_direct_outbound_call_has_a_bounded_timeout": (
        15.0,
        "AST sweep of the production tree for outbound calls: 8.36s idle, 27.84s at 5.7x load (#2691)",
    ),
    "src.tests.unit.test_sec3_outbound_gate::test_no_production_module_imports_the_raw_urlopen": (
        15.0,
        "second AST sweep of the production tree in the same module: 8.79s idle, 26.00s at 5.7x load (#2691)",
    ),
    "src.tests.suite.test_sum_xlsx_export_import_cap_symmetry::test_export_refuses_to_emit_an_unimportable_xlsx": (
        10.0,
        "xlsx export measured 7.77s at a 1.46 load factor (#3330), 7.68s at 1.79 (#3333), about 4.3s idle",
    ),
    "src.tests.security.test_ratelimit_bot_principal_gate_static_guard::test_no_ungated_user_id_keyed_manual_limiter_in_routes": (
        9.0,
        "route scan measured 7.15s at a 1.39 load factor (#3330), 7.23s at 1.79 (#3333), about 4.0s idle",
    ),
    "src.tests.security.test_client_error_message_disclosure_ratchet::test_no_undocumented_dynamic_error_message_in_routes": (
        16.0,
        "route scan measured 10.54s at a 1.87 load factor (#3328), 12.59s at 1.79 (#3333), about 7.0s idle",
    ),
    "src.tests.api.test_public_route_authorization::test_every_public_route_has_a_declared_expectation": (
        10.0,
        "route scan measured 9.23s at a 1.79 load factor (#3333), about 5.2s idle",
    ),
    "src.tests.unit.test_sec100_ci_guard::test_real_tree_has_no_unallowlisted_findings": (
        61.0,
        "runs the dangerous-pattern guard over the real tree: 5.30s idle, 25.20s at 5.7x load (#2691), 39.89s beside the sibling shard's full-tree sweeps (#2879), 51.89s at a 2.83 load factor where both shards sweep the same tree (#2918), 36.23s at 2.81 (#2935)",
    ),
    # Same shape: a full AST sweep of src that runs while the other shard runs
    # its own sweeps. 4.93s idle, 13.71s in #2879 at a 2.42 load factor, where
    # the flat 5s budget allowed 12.1s.
    "src.tests.security.test_cookie_issuance_attributes_committed_tree_guard::test_no_production_cookie_issuer_sets_domain": (
        35.0,
        "cookie-issuer sweep of src: 4.93s idle, 13.71s at 2.42x load (#2879), "
        "21.11s at a 2.81 load factor (#2935), 28.72s at 1.79 (#3333)",
    ),
    "src.tests.security.test_token_audience_binding_structural_guard::test_registry_covers_every_committed_candidate": (
        15.0,
        "token-audience sweep of the committed tree: 7.80s idle, 12.14s at 2.34x "
        "load (#2882), 9.02s at 2.81 (#2935) -- within a tenth of the old budget",
    ),
    # Builds the real app (its own lifespan, middleware stack and routes) for
    # one assertion: 6.67s setup + 5.49s call idle, 25.09s in #2691 where two
    # pipelines shared the box. The budget covers standing the app up rather
    # than a slow assertion; a regression in the compression path still lands
    # well past it.
    "src.tests.features.test_response_compression::test_json_responses_are_gzipped_through_the_real_app": (
        18.0,
        "builds the real app: 12.16s setup+call idle, 25.09s at 5.7x load (#2691)",
    ),
    # Fixture-bound tests that run in a few hundredths of a second alone but
    # queue behind the shard's own four xdist workers and the sibling jobs on
    # the shared runner. Pipeline #2534 judged them against a 9.45s ceiling
    # (5s x1.89 load) and they measured 12.36-13.12s; the same commit's shard
    # jobs took 319.8s/347.6s, so the suite itself did not get slower. The
    # budget carries the shared-runner cost, as the media entries above do,
    # because a flat 5s gates the queue rather than the code.
    "src.tests.settings.test_key_charset_a1.TestA1EvilKeysRejected::test_set_rejects_evil_keys[../etc/passwd]": (
        15.0,
        "1.86s setup idle, 13.12s in #2534 under 4-worker shard contention",
    ),
    "src.tests.servers.test_operations.TestServerErrorPaths::test_create_server_invalid_name": (
        15.0,
        "0.12s setup idle, 12.82s in #2534 under the same shard contention",
    ),
    "src.tests.events.test_payloads.TestMessagePayloads::test_create_message_create": (
        15.0,
        "0.04s setup idle, 12.36s in #2534 under the same shard contention",
    ),
    # This one is genuinely over the default: it waits out the coalescing
    # window, so 5.89s is its own cost and 9.47s is that cost queued.
    "src.tests.suite.test_sum_coalescing::test_eviction_flushes_pending_sessions_without_data_loss": (
        12.0,
        "waits out the coalescing eviction window: 5.89s idle, 9.47s in #2534",
    ),
    # Its cost is the fixture, not the assertions: the test seeds 105 shared
    # workbooks one create_workbook + grant_workbook call at a time, then makes
    # four listing calls that are supposed to cost one grant read each. Under
    # the shard's own workers that seeding queues, and #2736 measured 14.77s
    # against a 14.75s ceiling -- a budget, not the code, being gated.
    "src.tests.suite.test_sum_workbook_listing_grant_batch::test_list_workbooks_page_bounds_keep_one_grant_query": (
        12.0,
        "seeds 105 shared workbooks one grant at a time: ~3s idle, 14.77s at 2.95x load (#2736)",
    ),
    "src.tests.unit.test_module_import_safety.TestModuleImportsBeforeLoggerSetup::test_every_production_module_imports": (
        55.0,
        "child-interpreter import of the whole tree: 2.7s idle, 7.7s at 2x "
        "oversubscription, 15.7s at 3x, and 42.66s at 4x load in pipeline #2826 "
        "as the production tree grew",
    ),
    "src.tests.unit.test_module_import_safety.TestModuleImportsBeforeConfigSetup::test_missing_config_fails_only_the_documented_way": (
        28.0,
        "child-interpreter import of the whole tree: 1.9s idle, 3.9s at 2x "
        "oversubscription, 6.9s at 3x, 19.9s in pipeline #2082 while the client "
        "repository's e2e job shared the box -- a single-threaded cold import is "
        "hit harder by a neighbouring CPU-bound pipeline than its loadavg (1.84 "
        "on 4 cores) suggests, and 22.63s at a 2.81 load factor (#2935), so this "
        "budget carries the shared-box measurement rather than the idle cost "
        "multiplied by the load factor",
    ),
    "src.tests.api.test_openapi_snowflake_ids::test_the_document_covers_the_api": (
        20.0,
        "builds the whole API's OpenAPI document for the module: 5.0-6.8s per build on "
        "the runner (#2046, which paid it eight times), 10-13s idle on the build box, "
        "27-31s with two pipelines sharing it",
    ),
    # The three tests that sweep the real repository (1,886 modules read and
    # parsed) are the same class as the import sweeps above: their cost is the
    # size of the tree, not the code under test, so they are priced per sweep
    # rather than by the 5s default. They measured 1.25-1.42s in-suite with the
    # box idle, and 5.06s/5.12s in pipeline #2060 -- the run that redded this
    # gate with all three a hair over the default -- where test:pytest runs
    # four files at a time on four cores and each sweep competes with three
    # other workers. Under the deliberate 3x oversubscription of
    # test:timing_under_load they measured 8.2s/14.4s/15.2s, so like the import
    # sweeps they are past the budget at that load; the ceiling is for the
    # suite's own concurrency, and a sweep that doubles at rest still trips it.
    "src.tests.security.test_audit_failopen::test_real_repository_manager_writes_all_resolve_the_caller": (
        25.0,
        "sweeps every manager in src/core: 1.42s idle, 5.12s at -n 4 on the runner "
        "(#2060), 14.4s at 3x oversubscription, 18.69s at a 2.81 load factor (#2935)",
    ),
    "src.tests.security.test_audit_failopen::test_real_repository_has_no_facade_probe_grants": (
        32.0,
        "sweeps every module under src for facade probes: 1.25s idle, 5.06s at -n 4 "
        "on the runner (#2060), 8.2s at 3x oversubscription, 19.20s at a 2.81 load "
        "factor (#2935), 26.37s at 1.79 (#3333)",
    ),
    "src.tests.security.test_audit_failopen::test_real_repository_routes_all_authenticate_and_authorize": (
        10.0,
        "inventories every route under src/api/routes: 1.25s idle, 15.2s at 3x "
        "oversubscription",
    ),
    # Drives a real RTCPeerConnection, so the cost is the media stack rather
    # than the assertion. ``apply_remote_offer`` waits up to 5s for ICE
    # gathering to report complete; on the runner that wait expires every time
    # (5.03s in pipeline #2133, twice, to the hundredth), while the same test
    # takes 2.94s on the build box where gathering completes (call 0.04s,
    # teardown 1.04s). The ceiling has to cover the fixed wait it can hit, and
    # a real regression still lands well past it.
    "src.tests.voice.test_sfu_aiortc_offer::test_apply_remote_offer_returns_a_real_answer": (
        10.0,
        "real aiortc offer/answer: 2.94s on the build box, 5.03s on the runner "
        "(#2133) where ICE gathering never reports complete inside the adapter's "
        "fixed 5s wait",
    ),
    # The same cost, on the other end of the call: the assertion is 0.07s, but
    # standing up and tearing down a real ``RTCPeerConnection`` is not. Measured
    # 6.9-7.0s on the build box (2.25s setup, 4.6s teardown closing ICE/DTLS)
    # and 10.09s in pipeline #2213 -- over the 5.2s default even with the box
    # idle, so the unregistered id was a pipeline that could never go green.
    "src.tests.voice.test_voice_media_handshake_e2e::test_trickled_candidate_reaches_the_sfu_media_plane": (
        15.0,
        "real aiortc peer connection: 6.9-7.0s on the build box (2.25s setup, "
        "0.07s call, 4.6s teardown), 10.09s on the runner in #2213",
    ),
    # The same cost again, on both halves of the media plane: the assertion is
    # 0.2s, but the ICE/DTLS handshake and a real RTP frame (VP8-encoded for the
    # video case) are not -- and the teardown that closes them is the rest.
    # Neither id is a regression that got slower: a.1.0-180 passed this gate in
    # #2313 and failed it in #2314, the two pipelines one second apart on the
    # same commit, and #2313's own report shows the slowest test at 5.58s (the
    # import sweep, on its 20s budget) with these two under 5s in that run.
    # The load samples cannot explain the difference either: that job's sampler
    # reports load 5.4 on the 8 cpus it sees (0.63-0.72 load/cores over both
    # pipelines), so the load factor stayed at 1.0 and held a 5s ceiling -- yet
    # the same tests cost 5.18s. What the sampler cannot see is cgroup CPU-quota
    # throttling, which stalls the process without raising /proc/loadavg, and
    # crypto/ICE syscalls on a virtualised box are what these tests mostly do.
    # So the ceiling is the media stack's, not the assertions': 0.26s of call
    # and 3.5s of teardown measured here, against 5.18s/5.20s in #2314, which is
    # the budget the two aiortc entries above already carry. A real regression
    # still fails on the assertions (never connected, only N frames) rather than
    # on the wall clock.
    "src.tests.voice.test_sfu_aiortc_media::test_media_flows_from_client_to_the_aiortc_sfu": (
        10.0,
        "real aiortc client-to-SFU call: 0.26s of assertion and 3.5s of teardown "
        "(closing ICE/DTLS), 5.18s on the runner in #2314 while the same commit "
        "passed in #2313",
    ),
    "src.tests.voice.test_sfu_aiortc_degraded_media::test_a_degraded_peer_still_receives_video_over_rtp": (
        10.0,
        "real aiortc receiver plus VP8 video over RTP, before and after the "
        "hint: 0.26s of assertion and 3.5s of teardown, 5.20s on the runner in "
        "#2314 while the same commit passed in #2313",
    ),
    # The full-tree sweeps below all cost the repository, not the code under
    # test: each walks src/ (about 1,200 modules) and parses every file with
    # ``ast``. They were priced at the 5s default when the tree was smaller;
    # after the a23x backlog (which added several hundred modules and their
    # guard tests) pipeline #2813 measured them at 22-65s on a runner whose own
    # load samples were at the 4x cap, so the flat default gated the tree's
    # size rather than a regression. The budgets are the measured cost with
    # headroom; a sweep that doubles at rest still trips them.
    "src.tests.security.test_config_yaml_parse_structural_guard::test_scan_is_not_vacuous": (
        40.0,
        "YAML-parse sweep of the committed tree: 30.23s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_config_yaml_parse_structural_guard::test_yaml_imports_are_exactly_the_documented_modules": (
        30.0,
        "second committed-tree sweep in the same module: 19.37s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_plain_getlogger_sanitization_guard::test_detector_finds_exactly_the_documented_safe_sites": (
        50.0,
        "logger-interpolation sweep of src: 35.54s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_plain_getlogger_sanitization_guard::test_registry_covers_every_committed_plain_module_logger": (
        35.0,
        "registry sweep of every module logger: 26.01s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_plain_getlogger_sanitization_guard::test_no_unfiltered_user_controlled_log_interpolation": (
        40.0,
        "interpolation audit of the committed tree: 29.36s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_validator_anchor_control_char_structural_guard::test_committed_tree_sweep_detector_is_non_vacuous": (
        35.0,
        "control-char validator sweep of src: 25.67s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_validator_anchor_control_char_structural_guard::test_documented_loose_exceptions_are_exactly_the_sweep_findings": (
        30.0,
        "second validator sweep in the same module: 21.36s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_validator_anchor_control_char_structural_guard::test_no_new_loose_or_control_permissive_validator_in_committed_tree": (
        25.0,
        "third validator sweep in the same module: 18.47s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_controlled_fetch_site_structural_guard::test_registry_enumerates_every_controlled_fetch_site": (
        30.0,
        "controlled-fetch sweep of src: 21.16s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_controlled_fetch_site_structural_guard::test_sweep_detector_fires_on_the_real_documented_sites": (
        35.0,
        "second fetch sweep in the same module: 26.76s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_controlled_fetch_site_structural_guard::test_allowlist_is_exactly_the_sweep_findings": (
        35.0,
        "third fetch sweep in the same module: 26.11s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_controlled_fetch_site_structural_guard::test_no_new_unguarded_controlled_fetch_in_committed_tree": (
        20.0,
        "fourth fetch sweep in the same module: 15.10s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_ip_canonicalization_structural_guard::test_no_new_raw_ip_blind_index_key_in_committed_tree": (
        55.0,
        "IP canonicalisation sweep of src: 42.14s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_ip_canonicalization_structural_guard::test_committed_tree_sweep_detector_is_non_vacuous": (
        45.0,
        "second IP sweep in the same module: 31.94s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_ip_canonicalization_structural_guard::test_documented_raw_exceptions_are_exactly_the_sweep_findings": (
        45.0,
        "third IP sweep in the same module: 32.03s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_secret_literal_entropy_guard::test_tracked_src_tree_has_no_unallowlisted_secret_literals": (
        80.0,
        "entropy sweep of every tracked file under src: 50.60s at 4x load (#2813)",
    ),
    "src.tests.security.test_decompression_site_bounds_static_guard::test_every_decompression_site_is_registered": (
        30.0,
        "decompression-site sweep of src: 19.34s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_channel_alias_authz_gate_structural_guard::test_enumerated_gates_match_registry_exactly": (
        45.0,
        "channel-gate sweep of every route module: 31.77s at 4x load (#2826, after the shared blob cache)",
    ),
    "src.tests.security.test_security_verdict_cache_single_flight_guard::test_enumeration_is_non_vacuous": (
        70.0,
        "verdict-cache sweep of the tree: 44.74s at 4x load (#2813)",
    ),
    "src.tests.security.test_regex_anchor_security_guard::test_no_undocumented_end_anchored_validator": (
        60.0,
        "regex-anchor sweep of src: 39.59s at 4x load (#2813)",
    ),
    "src.tests.security.test_serialization_size_representation_guard::test_scan_is_not_vacuous": (
        60.0,
        "serialization-size sweep of src: 38.34s at 4x load (#2813)",
    ),
    "src.tests.security.test_no_bare_print_in_production_src_guard::test_no_bare_print_in_committed_production_src": (
        60.0,
        "bare-print sweep of the production tree: 37.35s at 4x load (#2813)",
    ),
    "src.tests.security.test_cookie_clear_attributes_structural_guard::test_every_cookie_clear_carries_issuance_attributes": (
        60.0,
        "cookie-clear sweep of src: 37.11s at 4x load (#2813)",
    ),
    "src.tests.security.test_broad_swallow_gate_fail_closed_static_guard::test_no_unregistered_broad_swallow_grants": (
        55.0,
        "broad-swallow sweep of src: 35.77s at 4x load (#2813)",
    ),
    "src.tests.security.test_unwired_gate_fail_closed_static_guard::test_sweep_is_not_vacuous": (
        50.0,
        "unwired-gate sweep of src: 31.77s at 4x load (#2813)",
    ),
    "src.tests.security.test_permission_scope_mismatch_static_guard::test_alias_resolution_is_active_on_real_tree": (
        45.0,
        "permission-scope sweep of src: 30.51s at 4x load (#2813)",
    ),
    "src.tests.security.test_permission_scope_mismatch_static_guard::test_every_documented_exception_currently_matches_a_finding": (
        40.0,
        "second permission-scope sweep in the same module: 27.01s at 4x load (#2813)",
    ),
    "src.tests.security.test_permission_scope_mismatch_static_guard::test_permission_scope_guard_has_no_unexpected_mismatch": (
        40.0,
        "third permission-scope sweep in the same module: 26.73s at 4x load (#2813)",
    ),
    "src.tests.security.test_permission_scope_mismatch_static_guard::test_dict_gate_scan_is_active_on_real_tree": (
        40.0,
        "fourth permission-scope sweep in the same module: 26.67s at 4x load (#2813)",
    ),
    "src.tests.security.test_bulk_destructive_op_authorization_guard::test_no_new_ungated_bulk_destructive_op_in_committed_tree": (
        40.0,
        "bulk-destructive sweep of src: 26.09s at 4x load (#2813)",
    ),
    "src.tests.security.test_shared_config_cache_copy_isolation_guard::test_structural_sweep_has_no_unclassified_byref_cache_returns": (
        40.0,
        "shared-config-cache sweep of src: 25.40s at 4x load (#2813)",
    ),
    "src.tests.security.test_credential_strength_final_guard::test_all_shared_key_setting_sites_are_classified": (
        35.0,
        "shared-key-setting sweep of src: 22.12s at 4x load (#2813)",
    ),
    "src.tests.messaging.test_group_dm_insertion_surface_completeness::test_sql_write_surface_is_only_the_participant_repository": (
        65.0,
        "SQL write-surface sweep of src: 41.22s at 4x load (#2813)",
    ),
    "src.tests.messaging.test_group_dm_insertion_surface_completeness::test_repo_inserts_are_only_called_by_the_service_insertors": (
        45.0,
        "second insertion-surface sweep in the same module: 29.91s at 4x load (#2813)",
    ),
    "src.tests.messaging.test_group_dm_insertion_surface_completeness::test_every_insertor_caller_is_a_registered_gated_site": (
        35.0,
        "third insertion-surface sweep in the same module: 23.50s at 4x load (#2813)",
    ),
    # The chunked import builds a 1,000,000-cell workbook and pushes it through
    # the real CSV import path: 62.46s of call on an idle box (measured), 99.84s
    # on the #2813 runner. Its cost is the fixture, not an assertion.
    "src.tests.suite.test_sum_import_workbook_size_cap::test_chunked_import_cannot_publish_unreadable_workbook": (
        140.0,
        "builds and imports a 1M-cell workbook: 62.46s idle, 99.84s at 4x load (#2813)",
    ),
    "src.tests.suite.test_sum_import_workbook_size_cap::test_ordinary_import_still_lands_after_the_guard": (
        20.0,
        "imports a normal workbook behind the same guard: 8.42s idle",
    ),
    # Three more whole-tree scans that the 5s ceiling caught only when pipeline
    # #2826 ran at the 4x load factor: each walks src/, reads it and parses it,
    # so its cost is the repository's size rather than a regression. Measured
    # against the same reports the gate judged; a scan that doubles still trips
    # the budget.
    "src.tests.security.test_duplicate_aggregate_read_static_guard::test_no_unclassified_duplicate_aggregate_reads_in_source_tree": (
        50.0,
        "duplicate-aggregate-read sweep of src/: 37.64s at 4x load (#2826)",
    ),
    "src.tests.security.test_regex_anchor_security_guard::test_scan_is_not_vacuous": (
        40.0,
        "regex-anchor sweep of src/: 27.91s at 4x load (#2826)",
    ),
    "src.tests.security.test_sec100_http_timeout::test_transport_scan_is_not_vacuous": (
        35.0,
        "outbound-transport sweep of src/: 26.77s at 4x load (#2826)",
    ),
    # Four tests that the flat 5s ceiling caught by a hair when shard 1 ran as a
    # *retry* (#2932): the retried job was alone on the box, so its load samples
    # justified no allowance and every budget was the registered one. Each is
    # 5.02-5.08s there against 0.05-0.5s on an idle developer box -- the shared
    # runner's cost, not the test's work -- and the same suite passed at higher
    # load factors before the wedge. Budgets carry that measured cost; a test
    # that doubles still trips them.
    "src.tests.security.test_api_security.TestAPIRouteSecurity::test_api_validates_file_uploads": (
        8.0,
        "5.08s at load factor 1 on the shared runner (#2932), 0.1s locally",
    ),
    "src.tests.unit.test_appcore_boundaries_regressions.TestFullApplicationRoundTrip::test_valid_payload_is_unchanged": (
        8.0,
        "5.07s at load factor 1 on the shared runner (#2932), 0.5s locally",
    ),
    "src.tests.unit.test_harden_wave_area.TestWebPushEndpoint::test_https_endpoint_is_delivered": (
        8.0,
        "5.04s at load factor 1 on the shared runner (#2932), 0.1s locally",
    ),
    "src.tests.unit.test_ssrf_handrolled_ip_gates_regression::test_public_targets_remain_allowed_by_both_gates[https://example.com/report.json]": (
        8.0,
        "5.02s at load factor 1 on the shared runner (#2932), 0.1s locally",
    ),
    # Tests introduced with the 1.0.0a253 hardening work that do real work
    # rather than waiting: they scan the committed tree, build the app with
    # SQLite fixtures, or collect a capped 100k-row export under tracemalloc.
    # Their idle cost is 1.8-15.9s on the build box and pipeline #3562 measured
    # 8.0-31.3s on the shared runner, above the flat 5s ceiling. Budgets carry
    # the measured cost with headroom; a real slowdown still crosses them.
    "src.tests.dsar.test_dsar_export_streaming_bounded_memory::test_collection_issues_sql_limit_and_peak_is_subject_independent": (
        40.0,
        "collects the 100k-row cap twice under tracemalloc: 9.34s idle, 31.31s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_membership_moderation_http_contract::test_membership_changes_dispatch_gateway_member_events": (
        24.0,
        "drives real membership/moderation HTTP routes with gateway dispatch: 15.89s idle, 16.31s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[audit_log]": (
        18.0,
        "builds the app and walks every family: 3.30s idle, 12.20s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[messages]": (
        16.0,
        "builds the app and walks every family: 1.75s idle, 11.07s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[search]": (
        16.0,
        "builds the app and walks every family: 1.92s idle, 10.74s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[sessions]": (
        15.0,
        "builds the app and walks every family: 2.98s idle, 9.63s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[members]": (
        15.0,
        "builds the app and walks every family: 1.80s idle, 9.54s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_every_family_declares_bounded_pagination[notifications]": (
        20.0,
        "builds the app and walks every family: 1.82s idle, 14.53s at a 1.58 load factor (#3562)",
    ),
    "src.tests.api.test_pagination_contract::test_envelopes_stay_documented_shape": (
        20.0,
        "builds the app and checks every envelope shape: 3.04s idle, 15.01s at a 1.58 load factor (#3562)",
    ),
    "src.tests.security.test_sec_config_shadowing_static_guard::test_every_declared_ip_access_list_is_consumed": (
        15.0,
        "scans every declared IP access list in the tree: 2.90s idle, 10.03s at a 1.58 load factor (#3562)",
    ),
}


def _budget_seconds(
    test_id: str,
    threshold: float,
    budgets: Dict[str, Tuple[float, str]],
) -> float:
    """Return the effective ceiling for *test_id* (its budget, else threshold)."""
    entry = budgets.get(test_id)
    return entry[0] if entry else threshold


def stale_budgets(
    seen_ids: set,
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
) -> List[str]:
    """Return registered test ids that appear in no report (stale exemptions)."""
    effective = SLOW_TEST_BUDGETS if budgets is None else budgets
    return sorted(tid for tid in effective if tid not in seen_ids)


# A budget is re-derived once a test uses this share of it. Below the trigger
# there is headroom left; above it the next run that is a little busier reds a
# test that did no more work. Seven entries were re-budgeted by hand after
# #2935 measured them at 113-211% of their budgets while the load factor kept
# the gate green, which is the work :func:`budget_suggestions` does from now on.
SUGGEST_TRIGGER_FRACTION = 0.85
# Room a proposal leaves over the worst duration the reports hold.
SUGGEST_HEADROOM = 1.2


def suggest_budget(
    duration: float,
    current: float,
    trigger_fraction: float = SUGGEST_TRIGGER_FRACTION,
    headroom: float = SUGGEST_HEADROOM,
) -> Optional[float]:
    """The budget *duration* justifies, or ``None`` when *current* still fits.

    *current* is the ceiling the test was judged by: its registered budget, or
    the job's threshold when it has none. The proposal carries *headroom* over
    the measured duration, rounded up to a whole second, and it is always larger
    than *current* -- a suggestion that lowered a budget would be a tightening
    nobody measured, and this gate reports what a run justified rather than
    guessing at what the test should cost.
    """
    if not math.isfinite(duration) or duration < 0 or not math.isfinite(current):
        return None
    if duration < current * trigger_fraction:
        return None
    return float(max(math.ceil(duration * headroom), math.ceil(current) + 1))


def budget_suggestions(
    measurements: Dict[str, Tuple[float, float]],
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
) -> List[Tuple[str, float, float, float, float]]:
    """Return ``(test_id, proposed, duration, current, load_factor)`` rows.

    *measurements* maps a test id to the worst ``(duration, load factor)`` any
    report of one run measured, so a test is proposed on the slower of the
    shards it ran in.

    Only registered tests are proposed. A registered budget is a recorded
    judgement that this test costs more than the default threshold, set from a
    measurement like the one in hand -- so a run that contradicts it, or that
    comes within :data:`SUGGEST_TRIGGER_FRACTION` of it, has evidence worth
    acting on. An unregistered test is judged by the job's threshold scaled by
    the run's own load factor, and its measurement alone cannot say whether it
    is expensive or merely queued: proposing on every 8s test under a 2.8 load
    factor would re-derive the whole suite from one busy afternoon. Those still
    fail the gate when they leave the ceiling, which is when a budget is
    written for them deliberately.
    """
    effective = SLOW_TEST_BUDGETS if budgets is None else budgets
    rows: List[Tuple[str, float, float, float, float]] = []
    for test_id, (duration, factor) in measurements.items():
        registered = effective.get(test_id)
        if registered is None:
            continue
        current = registered[0]
        proposed = suggest_budget(duration, current)
        if proposed is None:
            continue
        rows.append((test_id, proposed, duration, current, factor))
    rows.sort(key=lambda row: row[1], reverse=True)
    return rows


def render_budget_suggestions(
    rows: List[Tuple[str, float, float, float, float]],
    pipeline: str,
) -> str:
    """Render proposals as registry entries ready to paste into the dict."""
    lines = [
        f"# Slow-test budgets re-derived from pipeline {pipeline} by",
        "# ci-tooling/check_slow_tests.py --suggest-out. Each entry is the worst",
        f"# duration that run measured with {SUGGEST_HEADROOM:g}x headroom.",
        "# Copy the entries you accept into SLOW_TEST_BUDGETS. Nothing here is",
        "# applied automatically: a budget is a statement about what the test",
        "# costs, and a noisy run is worth reading before it is believed.",
        "",
    ]
    if not rows:
        lines.append(
            f"# No test ran within {SUGGEST_TRIGGER_FRACTION:.0%} of its ceiling."
        )
        return "\n".join(lines) + "\n"
    for test_id, proposed, duration, current, factor in rows:
        scaled = f" at a {factor:g} load factor" if factor != 1 else ""
        lines.extend(
            [
                f'    "{test_id}": (',
                f"        {proposed:g},",
                f'        "re-budgeted from {current:g}s: {duration:.2f}s{scaled} '
                f'(#{pipeline})",',
                "    ),",
            ]
        )
    return "\n".join(lines) + "\n"


def _parse_report(xml_path: str) -> Element:
    """Parse a JUnit report, raising ``ValueError`` if it cannot be read."""
    try:
        with open(xml_path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise ValueError(f"cannot read report {xml_path}: {exc}") from exc
    # Fail closed on DTD/entity declarations: a pytest JUnit report never
    # contains them, and the stdlib parser fallback above is not hardened
    # against entity-expansion attacks.
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError(
            f"cannot read report {xml_path}: DTD/entity declarations are not allowed"
        )
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"cannot read report {xml_path}: {exc}") from exc
    if root is None:
        raise ValueError("report has no root element")
    return root


def load_room_factor(
    lines: List[str], max_factor: float = MAX_LOAD_FACTOR
) -> Optional[float]:
    """The factor a busy box justifies, from its 1-minute load samples.

    Each line is ``<load average> <cores>``, written by a test job's sampler
    every couple of seconds while the suite ran (see ``test:pytest`` in
    ``.gitlab-ci.yml``). The busiest sample wins: load 8 on 4 cores is a factor
    of 2, which is what the two pipelines sharing this runner produced when
    #2071 redded tests that cost half their measured time.

    The load average counts every runnable task, not just this job's, which is
    the part of a wall clock nothing inside the job can see. It is clamped to
    ``[1, max_factor]``: a factor never tightens a ceiling (a test is never
    judged by more than its registered budget), and a permanently loaded box
    cannot buy more than the cap.

    :param lines: The sampler's output, one ``LOAD CORES`` sample per line.
    :param max_factor: The largest factor the samples may justify.
    :returns: The factor, or ``None`` when no line parses (no sampler).
    """
    worst: Optional[float] = None
    for line in lines:
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            load = float(parts[0])
            cores = int(parts[1])
        except ValueError:
            continue
        if not math.isfinite(load) or load < 0 or cores < 1:
            continue
        ratio = load / cores
        if worst is None or ratio > worst:
            worst = ratio
    if worst is None:
        return None
    return round(min(max(worst, 1.0), max_factor), 2)


def load_factor_from_log(
    path: str, max_factor: float = MAX_LOAD_FACTOR
) -> Optional[float]:
    """Read a job's load samples from disk, or ``None`` when there are none.

    A job that predates the sampler (or a locally assembled report set) has no
    log: the job is then held to its registered budget, which is not a reason
    to refuse the run.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return load_room_factor(handle.read().splitlines(), max_factor)
    except OSError as exc:
        print(f"check_slow_tests: no load samples in {path}: {exc}", file=sys.stderr)
        return None


def _testcase_duration(case: Element) -> float:
    """A testcase's own wall clock, or ``ValueError`` when it has none.

    Reading a missing or malformed ``time`` as 0.0 used to make every such
    testcase look instantaneous, which turned a reporter change (or a truncated
    report) into a green gate. A duration nobody can read is not a fast test, so
    the run is refused instead. A skipped testcase is not a counter-example: it
    did not run, has no work to measure, and is the only case that may stand at
    zero without a duration.
    """
    raw = case.get("time")
    try:
        duration = float(raw) if raw is not None else math.nan
    except (TypeError, ValueError):
        duration = math.nan
    if math.isfinite(duration) and duration >= 0:
        return duration
    if case.find("skipped") is not None:
        return 0.0
    name = case.get("name") or "<unnamed>"
    classname = case.get("classname") or "<unclassed>"
    raise ValueError(
        f"testcase {classname}::{name} has no usable time attribute "
        f"({raw!r}); it did not run rather than run instantly, and a report "
        f"without durations cannot be judged"
    )


def _did_not_run(case: Element) -> bool:
    """Whether *case* describes a test the runner skipped rather than ran.

    pytest writes ``<skipped>`` for a skipped test and for an xfail, even
    though an xfail executes, so the ``type`` attribute is what tells them
    apart. Calling an executed test unjudged would red a report that did its
    work; see :func:`main`.
    """
    skipped = case.find("skipped")
    if skipped is None:
        return False
    return skipped.get("type") != "pytest.xfail"


def _scan_tests(root: Element) -> List[Tuple[float, str]]:
    """Return ``(duration_seconds, test_id)`` for every testcase.

    ``test_id`` prefers the file path attribute (pytest's ``junit_family=xunit2``
    sets ``file``); it falls back to ``classname::name`` when absent. The
    duration is the report's own wall clock, which is the only thing the gate
    judges; a testcase that reports no usable one raises ``ValueError`` (see
    :func:`_testcase_duration`) rather than being counted as fast.
    """
    tests: List[Tuple[float, str]] = []
    for case in root.iter("testcase"):
        duration = _testcase_duration(case)
        name = case.get("name") or "<unnamed>"
        file_path = case.get("file") or ""
        classname = case.get("classname") or ""
        test_id = f"{file_path}::{name}" if file_path else f"{classname}::{name}"
        tests.append((duration, test_id))
    return tests


def slow_tests_from_root(
    root: Element,
    threshold: float,
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
    factor: float = 1.0,
) -> List[Tuple[float, str]]:
    """Return ``(duration, test_id)`` for every testcase over its budget.

    A testcase is slow when its wall clock exceeds its own registered budget,
    falling back to the global *threshold* when it has none. *factor* is the
    load allowance for the job the report came from (see
    :func:`load_room_factor`): it multiplies the ceiling, so a slice of the
    queue cannot red the job, while the duration reported is still the test's
    own.
    """
    effective = SLOW_TEST_BUDGETS if budgets is None else budgets
    slow: List[Tuple[float, str]] = []
    for duration, test_id in _scan_tests(root):
        if duration > _budget_seconds(test_id, threshold, effective) * factor:
            slow.append((duration, test_id))
    return slow


def find_slow_tests(
    xml_path: str,
    threshold: float,
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
    factor: float = 1.0,
) -> List[Tuple[float, str]]:
    """Parse a JUnit XML report file and return the slow tests in it."""
    return slow_tests_from_root(_parse_report(xml_path), threshold, budgets, factor)


def metrics_from_root(
    root: Element,
    job: str,
    threshold: float,
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
    factor: float = 1.0,
) -> Dict[str, object]:
    """Aggregate duration metrics from a parsed report root (feeds the CI trend)."""
    effective = SLOW_TEST_BUDGETS if budgets is None else budgets
    tests = _scan_tests(root)
    count = len(tests)
    total = sum(duration for duration, _ in tests)
    worst_duration, worst_test = max(tests, default=(0.0, ""))
    slow_count = sum(
        1
        for duration, tid in tests
        if duration > _budget_seconds(tid, threshold, effective) * factor
    )
    return {
        "job": job,
        "pipeline_id": os.environ.get("CI_PIPELINE_ID"),
        "ref": os.environ.get("CI_COMMIT_REF_NAME"),
        # Millisecond precision: locally pipeline_id is absent, so the
        # (job, timestamp) dedupe key in trend_publish.py must be unique per
        # snapshot — a 1-second grain would silently collapse two local runs.
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "test_count": count,
        "total_seconds": round(total, 3),
        "worst_test_seconds": round(worst_duration, 3),
        "worst_test": worst_test[:300],
        "slow_count": slow_count,
        # The ceiling this job was actually judged by, so a run reads back as the
        # rule it was held to: the database suite's 15s is not test:pytest's 5s.
        "ceiling_seconds": round(threshold * factor, 3),
        # The allowance its load samples bought, so a scaled ceiling can be read
        # back later; the trend merges metric objects whole, so an extra key is
        # harmless. 1 means the box was idle and the registered budget applied.
        "load_factor": factor,
    }


def report_metrics(
    xml_path: str,
    job: str,
    threshold: float,
    budgets: Optional[Dict[str, Tuple[float, str]]] = None,
    factor: float = 1.0,
) -> Dict[str, object]:
    """Parse a JUnit report file and aggregate its duration metrics."""
    return metrics_from_root(_parse_report(xml_path), job, threshold, budgets, factor)


def _job_label(idx: int, jobs: List[Tuple[str, Optional[float]]], xml_path: str) -> str:
    """Pick the job label for report ``idx``: explicit --job, else CI/env."""
    if idx < len(jobs) and jobs[idx][0]:
        return jobs[idx][0]
    env_job = os.environ.get("CI_JOB_NAME")
    if env_job:
        return env_job
    return os.path.splitext(os.path.basename(xml_path))[0]


def _job_ceiling(
    idx: int,
    jobs: List[Tuple[str, Optional[float]]],
    threshold: float,
) -> float:
    """The ceiling report ``idx`` is held to: its own, else ``--threshold``."""
    if idx < len(jobs) and jobs[idx][1] is not None:
        return float(jobs[idx][1])
    return threshold


def parse_job_spec(spec: str) -> Tuple[str, Optional[float]]:
    """Split a ``--job`` argument into ``(name, ceiling)``.

    ``NAME`` alone means the job is held to ``--threshold``; ``NAME=SECONDS``
    gives it a ceiling of its own. A malformed argument is a usage error rather
    than a silently ignored flag: a mistyped ceiling would leave the job judged
    by a threshold nobody meant to apply.
    """
    name, separator, seconds = spec.partition("=")
    if not name:
        raise ValueError(f"--job {spec!r}: expected NAME or NAME=SECONDS")
    if not separator:
        return name, None
    try:
        ceiling = float(seconds)
    except ValueError as exc:
        raise ValueError(
            f"--job {spec!r}: {seconds!r} is not a number of seconds"
        ) from exc
    if not math.isfinite(ceiling) or ceiling < 0:
        raise ValueError(
            f"--job {spec!r}: the ceiling must be a finite, non-negative number"
        )
    return name, ceiling


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fail when any test in a pytest JUnit XML report is slower than a "
            "threshold, and optionally emit per-job duration metrics."
        )
    )
    parser.add_argument(
        "xml_paths",
        nargs="+",
        metavar="XML",
        help="Path(s) to pytest --junitxml reports",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_THRESHOLD_SECONDS,
        help=f"Fail when a test exceeds this many seconds (default: {DEFAULT_THRESHOLD_SECONDS:g})",
    )
    parser.add_argument(
        "--job",
        action="append",
        default=[],
        help=(
            "Job label for each report, in order, optionally with a ceiling of its own "
            "(NAME or NAME=SECONDS; repeatable; defaults to CI_JOB_NAME)"
        ),
    )
    parser.add_argument(
        "--load-log",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Load samples for each report, in order, as written by the test job "
            "(repeatable; a report without one is held to its registered budget)"
        ),
    )
    parser.add_argument(
        "--metrics-out",
        default=None,
        help="Write a per-job metrics JSON array to this path (for the CI trend)",
    )
    parser.add_argument(
        "--suggest-out",
        default=None,
        metavar="PATH",
        # argparse %-formats every help string, so the share is written with
        # ``%%``; the bare percent raised "badly formed help string" on --help.
        help=(
            "Write the registry entries this report set justifies (budgets "
            f"within {SUGGEST_TRIGGER_FRACTION:.0%} of their ceiling) for "
            "review".replace("%", "%%")
        ),
    )
    args = parser.parse_args(argv)
    # A ceiling nobody can apply is not a ceiling: ``nan`` makes every
    # comparison in this gate false (so a 15-minute test passes) and ``inf`` is
    # the same hole, which is how a mistyped threshold turned the gate off.
    # ``--job NAME=SECONDS`` already refuses both (see parse_job_spec); the
    # global default did not.
    if not math.isfinite(args.threshold) or args.threshold < 0:
        parser.error(
            f"--threshold {args.threshold!r}: the ceiling must be a finite, "
            f"non-negative number of seconds"
        )
    # ``--metrics-out ""`` parses but is falsy, so the metrics file was never
    # written while the invocation looked like it asked for one.
    if args.metrics_out is not None and not args.metrics_out.strip():
        parser.error("--metrics-out needs a path")
    if args.suggest_out is not None and not args.suggest_out.strip():
        parser.error("--suggest-out needs a path")
    try:
        job_specs = [parse_job_spec(spec) for spec in args.job]
    except ValueError as exc:
        # Exit 2, the same as an unreadable report: the request is wrong, and
        # judging anything under a ceiling that was not understood is worse.
        parser.error(str(exc))
    if len(args.load_log) > len(args.xml_paths):
        parser.error(
            f"{len(args.load_log)} --load-log path(s) for "
            f"{len(args.xml_paths)} report(s)"
        )
    # ``--job`` is paired positionally too, so a surplus one names no report at
    # all: a ceiling written for a report that is not in this invocation is a
    # configuration error, not something to drop.
    if len(args.job) > len(args.xml_paths):
        parser.error(
            f"{len(args.job)} --job argument(s) for {len(args.xml_paths)} report(s)"
        )

    # Each offender carries the ceiling of the report it came from, scaled by the
    # load that report's job measured, so the printed budget is the one it was
    # actually judged by. The duration is always the test's own wall clock: the
    # load can only widen the ceiling, never red a test on its own.
    slow: List[Tuple[float, str, float, float]] = []
    metrics: List[Dict[str, object]] = []
    # Worst (duration, load factor) per test across the run's reports: the
    # budget a test needs is set by the slowest shard it ran in.
    measurements: Dict[str, Tuple[float, float]] = {}
    seen_ids: set = set()
    ceilings: List[Tuple[str, float, float]] = []
    for idx, xml_path in enumerate(args.xml_paths):
        # Parse each report exactly once and share the root between the slow
        # scan and the metrics pass (each was previously parsed separately).
        try:
            root = _parse_report(xml_path)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        job = _job_label(idx, job_specs, xml_path)
        nominal = _job_ceiling(idx, job_specs, args.threshold)
        factor = (
            load_factor_from_log(args.load_log[idx])
            if idx < len(args.load_log)
            else None
        ) or 1.0
        ceilings.append((job, round(nominal * factor, 3), factor))
        try:
            tests = _scan_tests(root)
        except ValueError as exc:
            print(f"ERROR: {xml_path}: {exc}", file=sys.stderr)
            return 2
        # A report with nothing in it judges nothing, and "no test exceeded its
        # budget" over it would be a green light for a suite that never ran.
        if not tests:
            print(
                f"ERROR: {xml_path} contains no testcases; a report that judged "
                f"nothing cannot pass a duration gate",
                file=sys.stderr,
            )
            return 2
        # A report can be non-empty and still have judged nothing: a run whose
        # whole selection skipped (a missing backend, a platform guard, an
        # xdist worker that never started) parses as a suite of 0-second
        # testcases, and "no test exceeded its budget" over it is again a
        # verdict nobody earned. xfail is the exception (see _did_not_run): it
        # is written as a skip but the test did execute.
        if all(_did_not_run(case) for case in root.iter("testcase")):
            print(
                f"ERROR: {xml_path} contains only skipped testcases; nothing "
                f"ran, so the report cannot vouch for the suite's duration",
                file=sys.stderr,
            )
            return 2
        seen_ids.update(tid for _, tid in tests)
        for duration, test_id in tests:
            stored = measurements.get(test_id)
            if stored is None or duration > stored[0]:
                measurements[test_id] = (duration, factor)
            budget = _budget_seconds(test_id, nominal, SLOW_TEST_BUDGETS) * factor
            if duration > budget:
                slow.append((duration, test_id, budget, factor))
        if args.metrics_out:
            metrics.append(metrics_from_root(root, job, nominal, factor=factor))

    # Fail closed on a budget that matches no testcase in any report: the test
    # was renamed or removed, so the exemption no longer applies to anything
    # and must be cleaned up rather than silently carried forever.
    stale = stale_budgets(seen_ids)
    if stale:
        for test_id in stale:
            print(
                f"ERROR: stale slow-test budget (no such testcase in the "
                f"report): {test_id}",
                file=sys.stderr,
            )
        return 2

    def _scaled(ceiling: float, factor: float) -> str:
        return f"{ceiling:g}s" + (f" x{factor:g} load factor" if factor != 1 else "")

    # How the ceiling is named in the verdict: one description when every report
    # is held to the same one (the wording this gate has always used), and per
    # job when they are not, so a reader can tell which ceiling binds which
    # report -- and which of them was scaled by a busy box.
    if len({(ceiling, factor) for _, ceiling, factor in ceilings}) <= 1:
        if ceilings:
            only, only_factor = ceilings[0][1], ceilings[0][2]
        else:
            only, only_factor = args.threshold, 1.0
        if only_factor == 1 and only == args.threshold:
            where = f"default {_scaled(only, only_factor)}"
        else:
            where = f"{_scaled(only, only_factor)} for every job"
    else:
        where = ", ".join(
            f"{job} {_scaled(ceiling, factor)}" for job, ceiling, factor in ceilings
        )

    for duration, test_id, budget, factor in sorted(slow, reverse=True):
        reason = SLOW_TEST_BUDGETS.get(test_id, (0.0, ""))[1]
        suffix = f"  [{reason}]" if reason else ""
        scaled = f" x{factor:g} load factor" if factor != 1 else ""
        print(f"SLOW TEST ({duration:.2f}s > {budget:g}s{scaled}): {test_id}{suffix}")

    # Suggestions are written even when the gate trips (and uploaded with
    # ``when: always``): a red run is exactly when its budgets want re-deriving,
    # and every pipeline -- release runs included -- re-derives them instead of
    # waiting for someone to notice a test sitting at its ceiling.
    if args.suggest_out:
        suggestions = budget_suggestions(measurements)
        pipeline = os.environ.get("CI_PIPELINE_ID") or "local"
        with open(args.suggest_out, "w", encoding="utf-8") as handle:
            handle.write(render_budget_suggestions(suggestions, pipeline))
        print(
            f"Wrote {len(suggestions)} slow-test budget suggestion(s) to "
            f"{args.suggest_out}"
        )

    # Metrics are written even when the gate trips: a red run's durations are
    # still worth recording (the artifact is uploaded with ``when: always``).
    if args.metrics_out:
        with open(args.metrics_out, "w", encoding="utf-8") as handle:
            json.dump(metrics, handle, indent=2)
        print(f"Wrote metrics for {len(metrics)} job(s) to {args.metrics_out}")

    if slow:
        print(
            f"FAIL: {len(slow)} test(s) slower than their budget "
            f"({where}; worst: {slow[0][0]:.2f}s)",
            file=sys.stderr,
        )
        return 1

    print(f"OK: no test exceeded its budget ({where})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
