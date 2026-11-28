"""PERF-61: a cached keyring pepper must not re-acquire the provider lock."""

import base64
import hashlib
import hmac

from src.utils.encryption import pepper as pepper_mod
from src.utils.encryption.core import keyring as keyring_mod

PEPPER = bytes(range(32))
PASSWORD = "correct horse battery staple"


class CountingLock:
    """Wrap a real lock and record acquisitions (no timing measurements)."""

    def __init__(self, real):
        self._real = real
        self.acquisitions = 0

    def __enter__(self):
        self.acquisitions += 1
        return self._real.__enter__()

    def __exit__(self, *exc_info):
        return self._real.__exit__(*exc_info)


class FakeKeyring:
    """Stand-in that counts keyring loads (the file-I/O path)."""

    def __init__(self, pepper):
        self._pepper = pepper
        self.gets = 0

    def get_or_create_pepper(self, pepper_id):
        self.gets += 1
        return self._pepper


def test_cached_pepper_read_skips_lock_and_io(monkeypatch, tmp_path):
    fake = FakeKeyring(PEPPER)
    constructed = []

    def build_keyring(*args, **kwargs):
        constructed.append((args, kwargs))
        return fake

    monkeypatch.setattr(keyring_mod, "Keyring", build_keyring)

    provider = pepper_mod.KeyringPepperProvider(
        "perf61", keyring_path=str(tmp_path / "system_keyring.json")
    )
    counting = CountingLock(provider._lock)
    provider._lock = counting

    expected = base64.b64encode(
        hmac.new(PEPPER, PASSWORD.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")

    # Cold miss: exactly one locked keyring load, correct HMAC result.
    assert provider.prehash(PASSWORD) == expected
    assert counting.acquisitions == 1
    assert len(constructed) == 1
    assert fake.gets == 1

    # Warm hits: no lock and no keyring/file I/O, identical HMAC output.
    for _ in range(10):
        assert provider.prehash(PASSWORD) == expected
    assert counting.acquisitions == 1
    assert len(constructed) == 1
    assert fake.gets == 1

    # A different password still reuses the cached pepper (no extra lock/IO).
    other = base64.b64encode(
        hmac.new(PEPPER, b"other", hashlib.sha256).digest()
    ).decode("ascii")
    assert provider.prehash("other") == other
    assert counting.acquisitions == 1
    assert len(constructed) == 1

    # close() invalidates the cache; the following read reloads under the lock.
    provider.close()
    assert counting.acquisitions == 2
    assert provider.prehash(PASSWORD) == expected
    assert counting.acquisitions == 3
    assert len(constructed) == 2
    assert fake.gets == 2
