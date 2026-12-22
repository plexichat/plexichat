# Plexichat Test Documentation

Comprehensive testing guide for the Plexichat messaging platform. This document covers test architecture, patterns, fixtures, execution strategies, and contribution guidelines.

## Table of Contents

1. [Overview](#overview)
2. [Test Architecture](#test-architecture)
3. [Test Organization](#test-organization)
4. [Running Tests](#running-tests)
5. [Fixture System](#fixture-system)
6. [Security Testing](#security-testing)
7. [Test Patterns](#test-patterns)
8. [Coverage & Quality](#coverage--quality)
9. [CI Integration](#ci-integration)
10. [Contributing](#contributing)

---

## Overview

The Plexichat test suite is designed for **speed**, **reliability**, and **comprehensive coverage**. Key characteristics:

- **Session-scoped database**: One database per test session (not per test)
- **User pooling**: Pre-created users with real Argon2 hashing (~5 seconds startup, reused across all tests)
- **Lazy module loading**: Modules initialized only when needed
- **Security-first**: Comprehensive security test patterns and fixtures
- **Real dependencies**: No mocked hashing or crypto operations in tests

### Test Statistics

- **Hundreds of test files** covering all modules across the current workspace
- **Security tests**: XSS, SQL injection, CSRF, auth bypass, rate limiting
- **Integration tests**: Full module interaction testing
- **Unit tests**: Validators, utilities, property-based testing

---

## Test Architecture

### Session-Scoped Database Strategy

Instead of creating a new database for each test file, we create **ONE database per session**:

```python
@pytest.fixture(scope="session")
def db_manager():
    """Session-scoped database - created once, used by all tests"""
    manager = DatabaseManager(test_dir="temp/test_session")
    manager.setup()
    yield manager
    manager.teardown()
```

**Benefits:**
- 100x faster test execution
- Consistent test state across modules
- Realistic database interactions

### User Pool System

Pre-created users with real Argon2 hashing are reused across tests:

```python
@pytest.fixture(scope="session")
def session_users(auth_manager):
    """Creates 20 users at session start (~5-10 seconds)"""
    users = []
    for i in range(20):
        user = auth_manager.register(
            username=f"pooluser_{i}_{uuid.uuid4().hex[:4]}",
            email=f"{username}@test.example.com",
            password=TEST_PASSWORD
        )
        users.append((user, username, password))
    return users
```

**When to use pool users:**
- Message sending tests
- Server interaction tests
- Relationship tests
- Any test that doesn't modify user credentials

**When to create fresh users:**
- Registration tests
- Password change tests
- 2FA setup tests
- Tests requiring specific user state

### Lazy Module Loading

Modules are loaded on-demand via `ModuleRegistry`:

```python
class ModuleRegistry:
    @property
    def auth(self):
        """Lazy load auth module"""
        if 'auth' not in self._cache:
            from src.core import auth
            auth.setup(self._db)
            self._cache['auth'] = auth
        return self._cache['auth']
```

**Benefits:**
- Faster test startup
- Only load what you need
- Better memory usage

---

## Test Organization

### Directory Structure

```
src/tests/
+-- api/                    # API route tests
|   +-- security/           # API security tests
|   |   +-- test_authentication_failures.py
|   |   +-- test_injection_attacks.py
|   |   +-- test_rate_limit_enforcement.py
|   +-- test_auth_routes.py
|   +-- test_message_routes.py
|   +-- conftest.py         # API-specific fixtures
+-- auth/                   # Authentication module tests
|   +-- test_login.py
|   +-- test_registration.py
|   +-- test_2fa.py
|   +-- test_sessions.py
+-- messaging/              # Messaging module tests
+-- servers/                # Server management tests
+-- security/               # Core security tests
|   +-- test_xss_prevention.py
|   +-- test_sql_injection.py
|   +-- test_csrf_protection.py
|   +-- test_comprehensive_security.py
+-- unit/                   # Fast unit tests
|   +-- test_validators.py
|   +-- test_property_based_validation.py
|   +-- test_real_hashing.py
+-- fixtures/               # Shared test fixtures
|   +-- database.py         # Database management
|   +-- modules.py          # Module registry
|   +-- security.py         # Security test utilities
|   +-- factories.py        # Entity factories
|   +-- config.py           # Test configuration
+-- conftest.py             # Root fixtures (session-scoped)
+-- README.md               # This file
```

Pytest configuration lives in the repository-root `pyproject.toml`
(`[tool.pytest.ini_options]`), not in this directory.

### Test Categories (Markers)

Tests are automatically marked based on their location:

```python
# Available markers
@pytest.mark.unit           # Fast unit tests, no database
@pytest.mark.integration    # Full module setup required
@pytest.mark.slow           # Intentionally slow (rate limiting)
@pytest.mark.auth           # Authentication tests
@pytest.mark.messaging      # Messaging tests
@pytest.mark.servers        # Server tests
@pytest.mark.api            # API route tests
@pytest.mark.security       # Security tests
```

---

## Running Tests

Pass an explicit test path (`src/tests/...`). A bare `pytest` falls back to
`testpaths` in `pyproject.toml` and silently runs the entire suite, which is
easy to mistake for a targeted run.

### Basic Test Execution

```bash
# Run all tests
pytest src/tests/

# Run with verbose output
pytest src/tests/ -v

# Run specific module tests
pytest src/tests/auth/
pytest src/tests/messaging/
pytest src/tests/security/

# Run specific test file
pytest src/tests/auth/test_login.py

# Run specific test function
pytest src/tests/auth/test_login.py::test_successful_login
```

### Running by Marker

```bash
# Run only unit tests (fast)
pytest -m unit

# Run only integration tests
pytest -m integration

# Run authentication tests
pytest -m auth

# Run security tests
pytest -m security

# Exclude slow tests
pytest -m "not slow"

# Combine markers
pytest -m "auth and not slow"
```

### Running the Database-Backed Suites

Most of the suite runs against SQLite and an in-memory Valkey double, so
backend-specific behaviour -- dialect SQL, Lua scripts, driver type coercion
-- only ever shows up against the real thing. Two throwaway containers cover
it:

```bash
docker run -d --name plexichat-test-pg -p 5432:5432 \
    -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres \
    -e POSTGRES_DB=test_db postgres:15-alpine
docker run -d --name plexichat-test-valkey -p 6379:6379 \
    valkey/valkey:8-alpine

USE_DOCKER=false POSTGRES_HOST=localhost VALKEY_HOST=localhost \
    pytest -m "not slow and not performance" \
    src/tests/test_postgres_docker.py src/tests/test_transactions.py \
    src/tests/test_database.py src/tests/test_production_simulation.py \
    src/tests/test_valkey_docker.py
```

`USE_DOCKER=false` tells the fixtures (`fixtures/postgres_docker.py`,
`fixtures/valkey_docker.py`) to attach to those servers rather than start
their own. With no reachable backend the tests **skip visibly** -- and the
`test:database_backends` CI job fails the pipeline if any of them skipped,
so a missing service can never masquerade as a green run.

### Parallel Execution

``pyproject.toml`` runs the suite under ``pytest-xdist`` by default: ``-n auto``
sizes the pool to the host's CPU count and ``--dist worksteal`` lets any idle
worker steal tests from the tail of a busy one, so one long file cannot leave
three workers idle at the end of the run. Tests are isolated per test (the
autouse fixtures reset config, caches, the wired module graph and globals, and
each database test copies the migrated template), so a file may span workers;
module-scoped fixtures build once in each worker that receives part of it. CI
keeps a second, stricter layout (``-n 4 --dist loadfile``, one file per worker)
so both scheduling shapes stay exercised.

```bash
# The default already runs in parallel; no flags needed.
pytest src/tests

# Pin an explicit worker count (overrides the addopts default).
pytest -n 4

# One file per worker: the shape CI's test:pytest job validates.
pytest -n 4 --dist loadfile

# Force one process -- needed by the benchmark job, the serial
# order-independence run, the timing-under-load gate, and anything that
# spawns its own processes.
pytest -n0

# Parallel with specific markers.
pytest -m "not slow"
```

### Order Independence

The suite must pass in **any** file order. A fixed default order can hide
order coupling -- a fixture that leaves process-global state behind for a
later file -- until it fails on a different machine or worker split. Two
pieces of tooling keep that honest:

**Seeded shuffle.** `--shuffle-seed <n>` runs the files in a reproducible
random order. Tests inside a file keep their order and stay adjacent in the
submitted queue, so a failure can be replayed with the same seed. Under the
default `--dist worksteal` a worker may steal part of a file once its own
queue drains; pass `--dist loadfile` when you need the stricter one-file-per-
worker placement while bisecting:

```bash
# Replay a CI order-dependence failure locally
pytest -n auto --shuffle-seed 424242

# Same order, one file per worker (the shape CI validates)
pytest -n auto --dist loadfile --shuffle-seed 424242
```

**Process-global leak guard.** The autouse `_app_logger_level_guard` in
`src/tests/_conftest/logger_isolation.py` fails any test or fixture that
leaves the process-global `"AppLogger"` level changed, naming the offending
test instead of letting a later file's `caplog` assertion fail mysteriously.
A fixture that intentionally reconfigures the logger wraps the call in
`isolated_logger(...)`, which restores the level, propagation flag, handlers,
filters and module singletons on exit.

CI runs the suite once in the default order (`test:pytest`) and once with a
fixed `--shuffle-seed` (`test:shuffled_order`), so order dependence is caught
on every merge request rather than by luck. The shuffled job runs four files
at a time on the merge path and in a single process on `master`
(`test:shuffled_order_serial`): a single process is the shape that can see one
file's leaked state reach every later file, so that exhaustive run is what
guards the branch a release is tagged from. A branch that needs that shape
before it reaches master can ask for it: start a pipeline with
`PLEXICHAT_SHUFFLED_SERIAL=1` and the serial job runs there in place of the
four-worker one. `src/tests/unit/test_ci_shuffled_gate_rules.py` pins both
shapes' rules.

### Deterministic Timing

Tests must not wait for a background effect with a fixed `time.sleep`. Under
`pytest-xdist` the host is oversubscribed, so a sleep tuned on an idle machine
is a flake on a loaded runner -- the effect is simply later than the guessed
budget. Two patterns keep timing-sensitive tests exact:

**Wait for the condition.** A test that observes a worker thread's first
cycle, an executor-driven database update, or a background log line should
poll the observable state using `wait_until` from
`src/tests/_conftest/waiting.py`. It returns as soon as the condition holds
and fails with the caller's message if a bounded timeout elapses, so the happy
path is as fast as the effect and a genuinely missing effect is a clear
failure rather than a stall:

```python
from src.tests._conftest.waiting import wait_until

wait_until(
    lambda: worker.cycles >= 2,
    timeout=10.0,
    message="worker thread did not complete two cycles",
)
```

`wait_until_async` is the same contract on an event loop: the predicate may be
sync or a coroutine, and the wait yields with `asyncio.sleep` between polls so
timers, transports and background tasks keep running. Pass `timeout` to match
the effect's budget:

```python
from src.tests._conftest.waiting import wait_until_async

await wait_until_async(
    lambda: peer.pc.connectionState == "connected",
    timeout=CONNECT_TIMEOUT_S,
    message=lambda: f"never connected: {peer.pc.iceConnectionState}",
)
```

`message` accepts a plain string or a zero-argument callable. The callable form
is only rendered when the timeout is actually reached, so it can read live
state (an ICE state, a frame count) for the failure instead of snapshotting it
at call time.

**Drive the clock, don't sleep through it.** Tests of window/TTL/refill logic
should advance a controlled clock instead of racing real time. The rate limiter
exposes one via the `rate_limit_clock` fixture, which stands in for the
manager's `time.time()` and the in-memory storage's `time.monotonic()`:

```python
def test_window_expires(rate_limit_manager, rate_limit_clock):
    rate_limit_clock.advance(61)  # exact boundary, no sleep
```

Sleeps that merely keep two operations apart (so a timestamp increases) or let
threads start before a concurrent action remain appropriate -- the rule is only
that a test must not *guess* how long a background effect will take. Every
such sleep is listed with its reason in
`src/tests/unit/test_intentional_sleep_sites.py`, and that registry is enforced
as a test: a new `time.sleep`/`asyncio.sleep` (or an extra one in a listed
file) fails until it is given a justification or replaced with a bounded wait,
so the next determinism sweep does not have to re-triage the tree.

Finally, these timing-sensitive suites are also run under deliberate CPU
contention on every merge request: `test:timing_under_load` (GitLab) and
`server-timing-under-load` (GitHub Actions) start busy-loop burners that
oversubscribe the box and then run the suites above. A wait whose budget is
generous on an idle machine but too tight on a loaded one fails there, instead
of flaking intermittently later. The job also runs the suites that assert a
real elapsed-time budget -- a cache fill, a batch flush, a dispatcher hop --
and `src/tests/unit/test_ci_timing_gate.py` pins both that selection and the
burner/`-n0` shape, so a refactor cannot quietly shrink the gate.

### Coverage Reporting

```bash
# Run with coverage (requires pytest-cov)
pytest --cov=src --cov-report=term-missing

# Generate HTML coverage report
pytest --cov=src --cov-report=html
# Open htmlcov/index.html in browser

# Coverage for specific module
pytest --cov=src.core.auth src/tests/auth/

# Minimum coverage threshold
pytest --cov=src --cov-fail-under=80
```

### Useful Options

```bash
# Stop on first failure
pytest -x

# Show local variables on failure
pytest -l

# Run last failed tests only
pytest --lf

# Run failed tests first, then rest
pytest --ff

# Show test durations
pytest --durations=10

# Verbose with short traceback
pytest -v --tb=short

# Very verbose (show all output)
pytest -vv -s

# Dry run (collect tests without running)
pytest --collect-only
```

---

## Fixture System

### Core Fixtures

#### Session-Scoped Fixtures

```python
# Database and modules (created once per session)
def test_example(auth_manager, messaging_manager, session_users):
    # Use pre-created session users
    user, username, password = session_users[0]
```

#### User Pool Fixtures

```python
# Single user from pool
def test_with_user(user_pool):
    user = user_pool.get_user()

# User with credentials
def test_with_credentials(user_pool):
    user, username, password = user_pool.get_user_with_credentials()

# User with token
def test_with_token(user_pool):
    user, token = user_pool.get_user_with_token()

# Multiple users
def test_with_users(two_users, three_users):
    user1, user2 = two_users
    user1, user2, user3 = three_users
```

#### Factory Fixtures

```python
# User factory (for creating fresh users)
def test_registration(auth_manager, user_factory):
    # Create fresh user (not from pool)
    user = user_factory.create(
        username="testuser",
        email="test@example.com",
        use_pool=False  # Force fresh creation
    )

# Server factory
def test_server_creation(server_manager, user_factory):
    owner = user_factory.create()
    server = server_manager.create(owner=owner, name="Test Server")

    # Server with members
    server, owner, members = server_factory.create_with_members(
        member_count=3
    )

# Conversation factory
def test_messaging(conversation_factory):
    # Create DM
    dm, user1, user2 = conversation_factory.create_dm()

    # Create group
    group, owner, participants = conversation_factory.create_group(
        participant_count=5,
        name="Test Group"
    )
```

#### Manager Fixtures

For tests requiring isolated database state:

```python
# Each manager gets a fresh in-memory database
def test_auth_manager(auth_manager):
    user = auth_manager.register("user", "user@test.com", "Pass123!")

def test_messaging_manager(messaging_manager):
    # Fresh database, no pre-existing data
    pass
```

#### API Testing Fixtures

```python
def test_api_endpoint(test_client, auth_headers):
    response = test_client.get(
        "/api/v1/users/me",
        headers=auth_headers
    )
    assert response.status_code == 200
```

### Custom Fixture Examples

```python
# Create a custom fixture for your test module
@pytest.fixture
def authenticated_users(user_pool, auth_manager):
    """Create multiple authenticated users"""
    users_with_tokens = []
    for _ in range(3):
        user, username, password = user_pool.get_user_with_credentials()
        result = auth_manager.login(username, password)
        users_with_tokens.append((user, result.token))
    return users_with_tokens

# Use in tests
def test_with_authenticated_users(authenticated_users):
    for user, token in authenticated_users:
        # Test authenticated operations
        pass
```

---

## Security Testing

### Security Fixtures

The test suite includes comprehensive security testing utilities in `fixtures/security.py`:

```python
from src.tests.fixtures.security import (
    XSSPayloads,
    SQLInjectionPayloads,
    MalformedInputs,
    AuthenticationPayloads,
    SecurityAssertions,
    SecurityTestHelper
)
```

### XSS Prevention Testing

```python
def test_message_xss_prevention(messaging_manager, user_pool, xss_payloads, security_assert):
    """Test that messages are protected against XSS"""
    user1 = user_pool.get_user()
    user2 = user_pool.get_user()
    dm = messaging_manager.create_dm(user1.id, user2.id)

    # Test all XSS payloads
    for payload in xss_payloads.all():
        try:
            msg = messaging_manager.send_message(
                user_id=user1.id,
                conversation_id=dm.id,
                content=payload
            )
            # Assert content was sanitized
            security_assert.assert_no_xss(msg.content, payload)
        except Exception:
            # Rejection is also acceptable
            pass
```

### SQL Injection Testing

```python
def test_login_sql_injection(auth_manager, sql_payloads, security_assert):
    """Test that login is protected against SQL injection"""
    for payload in sql_payloads.all():
        try:
            auth_manager.login(payload, "password")
        except Exception:
            # Should be rejected
            pass
```

### Input Validation Testing

```python
def test_username_validation(auth_manager, malformed_inputs):
    """Test username validation handles malformed inputs"""
    for malformed in malformed_inputs.all():
        with pytest.raises(Exception):
            auth_manager.register(
                username=malformed,
                email="test@test.com",
                password="Pass123!"
            )
```

### Authorization Testing

```python
def test_unauthorized_access(server_manager, user_pool):
    """Test that users cannot access resources they don't own"""
    owner = user_pool.get_user()
    unauthorized = user_pool.get_user()

    server = server_manager.create_server(
        owner_id=owner.id,
        name="Private Server"
    )

    # Unauthorized user should not be able to delete
    with pytest.raises(Exception):
        server_manager.delete_server(
            user_id=unauthorized.id,
            server_id=server.id
        )
```

### Security Test Helper

```python
def test_field_security(server_manager, user_pool, security_helper, xss_payloads):
    """Use security helper for common patterns"""
    owner = user_pool.get_user()

    # Test XSS in server name field
    security_helper.test_field_xss(
        create_fn=lambda name: server_manager.create_server(
            owner_id=owner.id,
            name=name
        ),
        field_name="name",
        xss_payloads=xss_payloads
    )
```

### Available Security Payloads

#### XSS Payloads
- Script tags (`<script>alert(1)</script>`)
- Event handlers (`<img onerror=alert(1)>`)
- JavaScript protocol (`javascript:alert(1)`)
- Data URIs, iframes, SVG vectors
- Style injection, HTML entities
- Encoded and polyglot payloads

#### SQL Injection Payloads
- Basic injection (`' OR '1'='1`)
- Union-based attacks
- Stacked queries (`'; DROP TABLE users--`)
- Time-based blind injection
- Boolean-based blind injection
- Error-based injection

#### Malformed Inputs
- Empty values, whitespace
- Extremely long strings
- Unicode edge cases
- Path traversal attempts
- Command injection patterns
- Format strings, invalid JSON
- Negative numbers, overflow values

---

## Test Patterns

### Pattern 1: Testing Registration

```python
def test_user_registration(auth_manager):
    """Test user registration with fresh user"""
    # Always create fresh users for registration tests
    user = auth_manager.register(
        username=f"newuser_{uuid.uuid4().hex[:8]}",
        email=f"newuser_{uuid.uuid4().hex[:8]}@test.com",
        password="SecurePass123!"
    )

    assert user.username.startswith("newuser_")
    assert user.email.endswith("@test.com")
```

### Pattern 2: Testing Message Sending

```python
def test_message_sending(messaging_manager, user_pool):
    """Test message sending with pool users"""
    user1 = user_pool.get_user()
    user2 = user_pool.get_user()

    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(
        user_id=user1.id,
        conversation_id=dm.id,
        content="Hello!"
    )

    assert msg.content == "Hello!"
    assert msg.author_id == user1.id
```

### Pattern 3: Testing Server Operations

```python
def test_server_creation(modules, user_factory, server_factory):
    """Test server creation with factories"""
    server, owner, members = server_factory.create_with_members(
        member_count=3,
        name="Test Server"
    )

    assert server.owner_id == owner.id
    assert len(members) == 3
```

### Pattern 4: Testing Authentication

```python
def test_login_logout_flow(auth_manager, user_pool):
    """Test complete auth flow"""
    user, username, password = user_pool.get_user_with_credentials()

    # Login
    result = auth_manager.login(username, password)
    assert result.token is not None

    # Verify token
    token_info = auth_manager.verify_token(result.token)
    assert token_info.user_id == user.id

    # Logout
    auth_manager.logout(result.token)

    # Verify token is invalid
    with pytest.raises(Exception):
        auth_manager.verify_token(result.token)
```

### Pattern 5: Testing Permissions

```python
def test_channel_permissions(server_manager, messaging_manager, server_factory, user_factory):
    """Test channel permission system"""
    server, owner, [member] = server_factory.create_with_members(
        member_count=1
    )

    channels = server_manager.get_channels(owner.id, server.id)
    channel = channels[0]

    # Owner can send messages
    msg = messaging_manager.send_message(
        user_id=owner.id,
        conversation_id=channel.id,
        content="Owner message"
    )
    assert msg is not None

    # Member can send messages (default permission)
    msg = messaging_manager.send_message(
        user_id=member.id,
        conversation_id=channel.id,
        content="Member message"
    )
    assert msg is not None
```

### Pattern 6: Testing Error Cases

```python
def test_invalid_operations(messaging_manager, auth_manager, user_pool):
    """Test that invalid operations are properly rejected"""
    user = user_pool.get_user()

    # Test invalid conversation ID
    with pytest.raises(Exception):
        messaging_manager.send_message(
            user_id=user.id,
            conversation_id=999999,
            content="Should fail"
        )

    # Test invalid user ID
    with pytest.raises(Exception):
        auth_manager.get_user(999999)
```

### Pattern 7: Property-Based Testing

```python
from hypothesis import given, strategies as st

@given(
    username=st.text(min_size=3, max_size=32, alphabet=st.characters(
        whitelist_categories=('Ll', 'Lu', 'Nd'),
        whitelist_characters='_-'
    ))
)
def test_username_validation_property(auth_manager, username):
    """Property-based test for username validation"""
    try:
        user = auth_manager.register(
            username=username,
            email=f"{username}@test.com",
            password="Pass123!"
        )
        # If registration succeeds, username should be preserved
        assert user.username == username
    except Exception:
        # Rejection is acceptable for some inputs
        pass
```

---

## Coverage & Quality

### Coverage Targets

- **Overall**: 80%+ line coverage
- **Core modules**: 90%+ line coverage
- **Security code**: 95%+ line coverage
- **API routes**: 85%+ line coverage

### Running Coverage Reports

```bash
# Full coverage report
pytest --cov=src --cov-report=term-missing --cov-report=html

# Coverage for specific module
pytest --cov=src.core.auth --cov-report=term

# Fail if below threshold
pytest --cov=src --cov-fail-under=80
```

### Coverage Configuration

Add to the repository-root `pyproject.toml`:

```ini
[tool.pytest.ini_options]
addopts =
    --cov=src
    --cov-report=term-missing
    --cov-report=html
    --cov-fail-under=80
```

### Quality Metrics

- **All tests must pass**: No skipped or expected failures
- **No test warnings**: Fix all deprecation warnings
- **Fast execution**: Session setup < 15 seconds, total runtime < 5 minutes
- **Deterministic**: Tests must be repeatable and order-independent
- **Isolated**: Tests must not depend on external services

---

## CI Integration

### GitHub Actions Example

```yaml
name: Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest

    steps:
    - uses: actions/checkout@v3
      with:
        submodules: recursive

    - name: Set up Python
      uses: actions/setup-python@v4
      with:
        python-version: '3.14.8'

    - name: Install dependencies
      run: |
        python -m pip install --upgrade pip
        pip install --require-hashes -r requirements/dev.txt

    - name: Run tests with coverage
      run: |
        pytest --cov=src --cov-report=xml --cov-report=term

    - name: Upload coverage
      uses: codecov/codecov-action@v3
      with:
        file: ./coverage.xml
        fail_ci_if_error: true
```

### GitLab CI Example

```yaml
test:
  image: python:3.14.8
  before_script:
    - pip install --require-hashes -r requirements/dev.txt
  script:
    - pytest --cov=src --cov-report=term --cov-report=html
  coverage: '/TOTAL.*\s+(\d+%)$/'
  artifacts:
    reports:
      coverage_report:
        coverage_format: cobertura
        path: coverage.xml
    paths:
      - htmlcov/
```

### Pre-commit Hook

Create `.git/hooks/pre-commit`:

```bash
#!/bin/bash
# Run tests before commit

echo "Running tests..."
pytest -x -m "not slow"

if [ $? -ne 0 ]; then
    echo "Tests failed. Commit aborted."
    exit 1
fi

echo "All tests passed!"
exit 0
```

Make executable:
```bash
chmod +x .git/hooks/pre-commit
```

---

## Contributing

### Writing New Tests

1. **Choose the right location**: Place tests in the module-specific directory
2. **Use appropriate fixtures**: Prefer pool users for speed, fresh users when needed
3. **Follow naming conventions**: `test_<feature>_<scenario>.py`
4. **Add docstrings**: Explain what the test validates
5. **Test both success and failure**: Happy path and error cases
6. **Include security tests**: XSS, SQL injection, authorization

### Test Structure Template

```python
"""
Test module for [feature name].

Tests cover:
- Basic functionality
- Error handling
- Edge cases
- Security (XSS, SQL injection, authorization)
- Integration with other modules
"""

import pytest


class TestBasicFunctionality:
    """Test basic [feature] operations."""

    def test_create_item(self, modules, user_pool):
        """Test creating an item."""
        user = user_pool.get_user()
        # Test implementation
        pass

    def test_read_item(self, modules, user_pool):
        """Test reading an item."""
        pass

    def test_update_item(self, modules, user_pool):
        """Test updating an item."""
        pass

    def test_delete_item(self, modules, user_pool):
        """Test deleting an item."""
        pass


class TestErrorHandling:
    """Test error cases and validation."""

    def test_invalid_input(self, modules):
        """Test handling of invalid input."""
        with pytest.raises(Exception):
            # Test that should fail
            pass

    def test_not_found(self, modules, user_pool):
        """Test handling of not found errors."""
        pass


class TestSecurity:
    """Test security aspects."""

    def test_xss_prevention(self, modules, user_pool, xss_payloads):
        """Test XSS prevention."""
        pass

    def test_authorization(self, modules, user_pool):
        """Test authorization checks."""
        pass


class TestIntegration:
    """Test integration with other modules."""

    def test_cross_module_interaction(self, auth_manager, user_pool):
        """Test interaction with other modules."""
        pass
```

### Best Practices

1. **Use descriptive test names**: `test_user_cannot_delete_other_users_messages`
2. **One assertion concept per test**: Focus on testing one thing
3. **Arrange-Act-Assert pattern**: Setup -> Execute -> Verify
4. **Clean up is automatic**: Session-scoped fixtures handle cleanup
5. **Avoid sleeps**: Use deterministic waits or mocks
6. **Test data isolation**: Use unique IDs (`uuid.uuid4().hex[:8]`)
7. **Document complex setups**: Add comments for non-obvious test setup

### Adding New Fixtures

Add module-specific fixtures in `conftest.py` files:

```python
# src/tests/mymodule/conftest.py
import pytest

@pytest.fixture
def my_module_fixture(auth_manager, user_pool):
    """Module-specific fixture."""
    # Setup
    user = user_pool.get_user()
    # Use appropriate manager instead of modules.mymodule
    # resource = appropriate_manager.create_resource(user.id)

    yield resource

    # Cleanup (if needed)
    # appropriate_manager.delete_resource(resource.id)
```

### Running Tests During Development

```bash
# Run tests in watch mode (pytest-watch is not in requirements/dev.txt)
pip install pytest-watch && ptw src/tests/mymodule/

# Run specific test repeatedly
pytest src/tests/mymodule/test_feature.py::test_specific -v

# Debug failing test
pytest src/tests/mymodule/test_feature.py::test_specific -vv -s --pdb
```

### Debugging Tests

```python
# Add breakpoint
def test_something(auth_manager, user_pool):
    user = user_pool.get_user()
    breakpoint()  # Execution will pause here
    # Use appropriate manager instead of modules.something
    # result = appropriate_manager.do_thing(user.id)
    assert result is not None

# Run with pdb on failure
pytest --pdb
```

### Common Issues

**Issue**: "User pool exhausted"
- **Solution**: Increase pool size in `conftest.py` or use `user_factory.create(use_pool=False)`

**Issue**: "Database locked"
- **Solution**: Ensure tests don't hold long transactions, use session-scoped DB

**Issue**: "Slow test execution"
- **Solution**: Use pool users instead of creating fresh users, mark slow tests

**Issue**: "Test order dependency"
- **Solution**: Tests should not depend on execution order, use isolated fixtures

---

## Quick Reference

### Common Commands

```bash
# Run all tests (parallel by default; see pyproject.toml)
pytest src/tests

# Run specific module
pytest src/tests/auth/

# Run with coverage
pytest --cov=src

# Force a single process (default is parallel)
pytest -n0

# Run marked tests
pytest -m auth

# Run excluding slow tests
pytest -m "not slow"

# Stop on first failure
pytest -x

# Show durations
pytest --durations=10
```

### Common Fixtures

```python
modules          # All modules (lazy loaded)
user_pool        # Pool of pre-created users
user_factory     # Factory for creating users
server_factory   # Factory for creating servers
conversation_factory  # Factory for creating DMs/groups
test_user        # Single user from pool
two_users        # Two users from pool
three_users      # Three users from pool
test_user_with_token  # User with auth token
xss_payloads     # XSS attack vectors
sql_payloads     # SQL injection vectors
malformed_inputs # Malformed input test cases
security_assert  # Security assertion helpers
```

### Useful Markers

```python
@pytest.mark.unit
@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.auth
@pytest.mark.messaging
@pytest.mark.security
```

---

## Additional Resources

- [Pytest Documentation](https://docs.pytest.org/)
- [Hypothesis Documentation](https://hypothesis.readthedocs.io/) (property-based testing)
- [Coverage.py Documentation](https://coverage.readthedocs.io/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)

---

**Last Updated**: 2026
**Test Framework**: pytest 9.1.1 (pinned in `requirements/dev.txt`)
**Python Version**: 3.14 (the Docker image pins `3.14.8`; see `docker/Dockerfile:1`)
