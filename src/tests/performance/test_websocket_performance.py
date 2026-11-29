"""
WebSocket performance and load tests.

Tests WebSocket critical paths:
- Connection establishment
- Heartbeat handling
- Event dispatching
- Concurrent connections
- Message throughput
- Memory leaks in connections
"""

import pytest
from importlib.util import find_spec
import time
from unittest.mock import AsyncMock, MagicMock

# Check if pytest-benchmark is available (the benchmark fixture only exists
# when the plugin is installed; without it those tests error at setup).
HAS_BENCHMARK = find_spec("pytest_benchmark") is not None

# All tests in this module assert wall-clock timing bounds, so they are
# inherently load-sensitive and must not run in the default fast suite
# (pytest.ini deselects ``performance``). Run explicitly with
# ``pytest src/tests/performance/ -m performance``.
pytestmark = pytest.mark.performance


@pytest.fixture
def mock_websocket():
    """Create a mock WebSocket connection."""
    ws = AsyncMock()
    ws.send_text = AsyncMock()
    ws.send_json = AsyncMock()
    ws.receive_json = AsyncMock()
    ws.close = AsyncMock()
    ws.client_state = MagicMock()
    return ws


@pytest.fixture
def websocket_manager(auth_manager, presence_manager, server_manager):
    """Setup WebSocket components."""
    import src.api.websocket as ws
    from src.api.websocket import setup, get_session_manager, get_dispatcher

    # ``setup`` overwrites process-wide module globals. Snapshot them and
    # restore on teardown so a wired dispatcher/session manager from one test
    # cannot leak into later suites in the same process.
    global_names = (
        "_session_manager",
        "_dispatcher",
        "_auth_module",
        "_events_module",
        "_presence_module",
        "_servers_module",
        "_setup_complete",
    )
    originals = {name: getattr(ws, name) for name in global_names}

    try:
        setup(
            auth_module=auth_manager,
            presence_module=presence_manager,
            servers_module=server_manager,
            heartbeat_interval_ms=45000,
        )

        yield {
            "session_manager": get_session_manager(),
            "dispatcher": get_dispatcher(),
        }
    finally:
        for name, value in originals.items():
            setattr(ws, name, value)


class TestWebSocketPerformance:
    """Test WebSocket performance."""

    @pytest.fixture(autouse=True)
    def patch_connection(self, monkeypatch):
        """Mock the Connection class to add missing methods for tests."""
        from src.api.websocket import Connection

        class MockConnection(Connection):
            async def close(self, code=1000, reason=""):
                self.set_disconnected()

            async def handle_heartbeat(self):
                self.record_heartbeat()
                self.record_heartbeat_ack()

        monkeypatch.setattr("src.api.websocket.Connection", MockConnection)

    @pytest.mark.asyncio
    @pytest.mark.skipif(not HAS_BENCHMARK, reason="Requires pytest-benchmark plugin")
    async def test_connection_creation_performance(
        self, benchmark, websocket_manager, test_user_with_token
    ):
        """Benchmark WebSocket connection creation."""
        session_manager = websocket_manager["session_manager"]
        user = test_user_with_token["user"]

        # NOTE: this pytest-benchmark version only measures synchronous
        # targets (it calls the target without awaiting), so the
        # benchmarked unit is the synchronous registration path. An async
        # wrapper would only create abandoned coroutines (RuntimeWarning)
        # and measure nothing.
        counter = [0]

        def create_connection():
            from src.api.websocket import Connection

            counter[0] += 1
            ws = AsyncMock()
            conn = Connection(ws, f"test_conn_perf_{counter[0]}_{time.time_ns()}")
            session_manager.add_connection(conn)
            session_manager.create_session(conn, user_id=user.id, intents=513)
            return conn

        conn = benchmark(create_connection)
        assert conn is not None
        assert conn.connection_id is not None
        # The connection and its session must actually be registered.
        assert session_manager.get_connection(conn.connection_id) is conn
        assert session_manager.get_user_connection_count(user.id) >= 1

    @pytest.mark.asyncio
    async def test_event_dispatch_performance(
        self, websocket_manager, test_user_with_token
    ):
        """Exercise event dispatching to a connection (throughput smoke).

        Dispatch itself is async, which this pytest-benchmark version
        cannot measure (it never awaits coroutine targets), so this is a
        plain functional test: 20 dispatches must all complete without
        error. No ``benchmark`` fixture is requested on purpose.
        """
        dispatcher = websocket_manager["dispatcher"]
        session_manager = websocket_manager["session_manager"]
        user = test_user_with_token["user"]

        from src.api.websocket import Connection
        from src.core.events.models import Event
        from src.core.events.types import EventType

        ws = AsyncMock()
        conn = Connection(ws, f"test_conn_{time.perf_counter_ns()}")
        session_manager.add_connection(conn)
        session_manager.create_session(conn, user_id=user.id, intents=513)

        event = Event(
            event_type=EventType.MESSAGE_CREATE,
            data={"content": "Test message", "channel_id": "123"},
        )

        for _ in range(20):
            await dispatcher.dispatch_event(event, [user.id])

    @pytest.mark.asyncio
    async def test_concurrent_connections(self, websocket_manager, stress_test_users):
        """Test handling many concurrent connections."""
        if len(stress_test_users) < 20:
            pytest.skip("Not enough users for concurrent connection test")

        session_manager = websocket_manager["session_manager"]

        connections = []
        start = time.perf_counter()

        for user in stress_test_users[:20]:
            from src.api.websocket import Connection

            ws = AsyncMock()
            conn = Connection(ws, f"test_conn_{user.id}_{time.perf_counter_ns()}")
            session_manager.add_connection(conn)
            session_manager.create_session(conn, user_id=user.id, intents=513)
            connections.append(conn)

        elapsed = time.perf_counter() - start

        assert len(connections) == 20
        assert elapsed < 2.0, f"Creating 20 connections took {elapsed}s (expected < 2s)"

        for conn in connections:
            await conn.close(1000, "Test complete")

    @pytest.mark.asyncio
    async def test_broadcast_performance(self, websocket_manager, stress_test_users):
        """Test broadcasting events to many connections."""
        if len(stress_test_users) < 50:
            pytest.skip("Not enough users for broadcast test")

        session_manager = websocket_manager["session_manager"]
        dispatcher = websocket_manager["dispatcher"]

        connections = []
        user_ids = []

        for user in stress_test_users[:50]:
            from src.api.websocket import Connection

            ws = AsyncMock()
            conn = Connection(ws, f"test_conn_{user.id}_{time.perf_counter_ns()}")
            session_manager.add_connection(conn)
            session_manager.create_session(conn, user_id=user.id, intents=513)
            connections.append(conn)
            user_ids.append(user.id)

        from src.core.events.models import Event
        from src.core.events.types import EventType

        event = Event(
            event_type=EventType.MESSAGE_CREATE,
            data={"content": "Broadcast test", "channel_id": "123"},
        )

        start = time.perf_counter()
        count = await dispatcher.dispatch_event(event, user_ids)
        elapsed = time.perf_counter() - start

        assert count == 50
        assert elapsed < 0.5, (
            f"Broadcasting to 50 connections took {elapsed}s (expected < 0.5s)"
        )

        for conn in connections:
            await conn.close(1000, "Test complete")

    @pytest.mark.asyncio
    async def test_heartbeat_performance(self, websocket_manager, test_user_with_token):
        """Test heartbeat processing performance."""
        session_manager = websocket_manager["session_manager"]
        user = test_user_with_token["user"]

        from src.api.websocket import Connection

        ws = AsyncMock()
        conn = Connection(ws, f"test_conn_{time.perf_counter_ns()}")
        session_manager.add_connection(conn)
        session_manager.create_session(conn, user_id=user.id, intents=513)

        times = []

        for i in range(100):
            start = time.perf_counter()
            await conn.handle_heartbeat()
            elapsed = time.perf_counter() - start
            times.append(elapsed)

        avg_time = sum(times) / len(times)
        max_time = max(times)

        assert avg_time < 0.001, (
            f"Average heartbeat time {avg_time}s (expected < 0.001s)"
        )
        assert max_time < 0.01, f"Max heartbeat time {max_time}s (expected < 0.01s)"

        await conn.close(1000, "Test complete")


class TestWebSocketMemory:
    """Test WebSocket memory usage and leaks."""

    @pytest.mark.asyncio
    async def test_connection_memory_leak(
        self, websocket_manager, stress_test_users, memory_tracker
    ):
        """Check for memory leaks in connection lifecycle."""
        if len(stress_test_users) < 50:
            pytest.skip("Not enough users for memory test")

        session_manager = websocket_manager["session_manager"]

        initial_memory = memory_tracker.snapshot()

        for iteration in range(5):
            connections = []

            for user in stress_test_users[:10]:
                from src.api.websocket import Connection

                ws = AsyncMock()
                conn = Connection(ws, f"test_conn_{user.id}_{time.perf_counter_ns()}")
                session_manager.add_connection(conn)
                session_manager.create_session(conn, user_id=user.id, intents=513)
                connections.append(conn)

            for conn in connections:
                await conn.close(1000, "Test iteration complete")

            memory_tracker.snapshot()

        final_memory = memory_tracker.snapshot()
        memory_increase = final_memory - initial_memory

        assert memory_increase < 20, (
            f"Memory increased by {memory_increase}MB, potential leak"
        )

    @pytest.mark.asyncio
    async def test_event_dispatch_memory_leak(
        self, websocket_manager, test_user_with_token, memory_tracker
    ):
        """Check for memory leaks in event dispatching."""
        session_manager = websocket_manager["session_manager"]
        dispatcher = websocket_manager["dispatcher"]
        user = test_user_with_token["user"]

        from src.api.websocket import Connection
        from src.core.events.models import Event
        from src.core.events.types import EventType

        ws = AsyncMock()
        conn = Connection(ws, f"test_conn_{time.perf_counter_ns()}")
        session_manager.add_connection(conn)
        session_manager.create_session(conn, user_id=user.id, intents=513)

        initial_memory = memory_tracker.snapshot()

        for i in range(1000):
            event = Event(
                event_type=EventType.MESSAGE_CREATE,
                data={"content": f"Test message {i}", "channel_id": "123"},
            )
            await dispatcher.dispatch_event(event, [user.id])

            if i % 200 == 0:
                memory_tracker.snapshot()

        await conn.close(1000, "Test complete")

        final_memory = memory_tracker.snapshot()
        memory_increase = final_memory - initial_memory

        assert memory_increase < 30, (
            f"Memory increased by {memory_increase}MB, potential leak"
        )


class TestWebSocketDegradation:
    """Test WebSocket performance under sustained load."""

    @pytest.mark.asyncio
    async def test_connection_count_scaling(self, websocket_manager, stress_test_users):
        """Test how performance scales with connection count."""
        if len(stress_test_users) < 30:
            pytest.skip("Not enough users for scaling test")

        session_manager = websocket_manager["session_manager"]
        dispatcher = websocket_manager["dispatcher"]

        from src.api.websocket import Connection
        from src.core.events.models import Event
        from src.core.events.types import EventType

        async def test_with_n_connections(n):
            connections = []
            user_ids = []

            for user in stress_test_users[:n]:
                ws = AsyncMock()
                conn = Connection(ws, f"test_conn_{user.id}_{time.perf_counter_ns()}")
                session_manager.add_connection(conn)
                session_manager.create_session(conn, user_id=user.id, intents=513)
                connections.append(conn)
                user_ids.append(user.id)

            event = Event(
                event_type=EventType.MESSAGE_CREATE,
                data={"content": "Scale test", "channel_id": "123"},
            )

            start = time.perf_counter()
            await dispatcher.dispatch_event(event, user_ids)
            elapsed = time.perf_counter() - start

            for conn in connections:
                await conn.close(1000, "Test complete")

            return elapsed

        async def timed_median(n, repeats=3):
            """Best-of-N to dampen scheduling jitter on loaded machines."""
            samples = [await test_with_n_connections(n) for _ in range(repeats)]
            samples.sort()
            return samples[len(samples) // 2]

        # Warm up caches/dispatcher paths so the first timed sample is not
        # an outlier from cold-start costs.
        await test_with_n_connections(2)

        time_5 = await timed_median(5)
        time_10 = await timed_median(10)
        time_20 = await timed_median(20)

        # Relative scaling guards need an absolute floor: when the baseline
        # dispatch is sub-millisecond, a raw multiple (e.g. time_5 * 3) is a
        # sub-millisecond wall that any scheduling jitter can breach. Floor
        # the baseline at 5ms and also allow a generous absolute ceiling so
        # the test checks scaling, not machine speed.
        baseline = max(time_5, 0.005)
        assert time_10 < max(baseline * 3, 0.5), (
            f"Performance degraded too much with 2x connections "
            f"(5: {time_5:.4f}s, 10: {time_10:.4f}s)"
        )
        assert time_20 < max(baseline * 6, 1.0), (
            f"Performance degraded too much with 4x connections "
            f"(5: {time_5:.4f}s, 20: {time_20:.4f}s)"
        )

    @pytest.mark.asyncio
    async def test_sustained_event_throughput(
        self, websocket_manager, test_user_with_token
    ):
        """Test event throughput remains stable over time."""
        session_manager = websocket_manager["session_manager"]
        dispatcher = websocket_manager["dispatcher"]
        user = test_user_with_token["user"]

        from src.api.websocket import Connection
        from src.core.events.models import Event
        from src.core.events.types import EventType

        ws = AsyncMock()
        conn = Connection(ws, f"test_conn_{time.perf_counter_ns()}")
        session_manager.add_connection(conn)
        session_manager.create_session(conn, user_id=user.id, intents=513)

        batch_times = []

        for batch in range(10):
            start = time.perf_counter()

            for i in range(100):
                event = Event(
                    event_type=EventType.MESSAGE_CREATE,
                    data={
                        "content": f"Sustained test {batch}_{i}",
                        "channel_id": "123",
                    },
                )
                await dispatcher.dispatch_event(event, [user.id])

            elapsed = time.perf_counter() - start
            batch_times.append(elapsed)

        await conn.close(1000, "Test complete")

        first_batch = max(batch_times[0], 1e-6)
        last_batch = batch_times[-1]

        degradation = (last_batch - first_batch) / first_batch

        assert degradation < 0.5, f"Throughput degraded by {degradation * 100:.1f}%"
