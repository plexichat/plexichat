"""The tier-config version token must not stat config.yaml on every lookup."""

import os
import time
from types import SimpleNamespace

import utils.config as config
from src.core import features


def test_tier_config_version_stats_config_file_at_most_once(monkeypatch):
    """Two consecutive admin tier-table lookups need at most one real disk stat.

    ``_tier_config_version`` is evaluated on every ``get_tier_configuration``
    call (the admin tier-listing endpoint). Its ``file_version(path)`` component
    is an ``os.stat`` of config.yaml: an unchanged file must not be re-stat'd
    on each request. The in-memory parts of the token still stay immediate.
    """
    features.invalidate_tier_configuration_cache()
    features.invalidate_tier_limits_cache()

    loader = config._config_instance
    config_path = str(loader.config_path)

    # Fresh throttle state + frozen clock so the short ceiling cannot elapse
    # mid-test. Pre-fix has no such state; monkeypatch adds it harmlessly.
    monkeypatch.setattr(
        features,
        "_tier_file_version_cache",
        {"at": 0.0, "version": None},
        raising=False,
    )
    frozen = time.monotonic()
    monkeypatch.setattr(features, "time", SimpleNamespace(monotonic=lambda: frozen))

    real_stat = os.stat
    stats = []

    def counting_stat(path, *args, **kwargs):
        try:
            p = os.fspath(path)
        except TypeError:
            p = str(path)
        if str(p) == config_path:
            stats.append(p)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)

    # Warm the snapshots before counting so a cache-miss rebuild (which also
    # touches the nested limits snapshot) is not attributed to repeat lookups.
    features.get_tier_configuration()
    stats.clear()

    first = features.get_tier_configuration()
    second = features.get_tier_configuration()

    assert first.limits == second.limits
    assert len(stats) <= 1, (
        f"tier config version stat'd {config_path} {len(stats)} times for two "
        "consecutive lookups; the disk mtime is unchanged and must be throttled"
    )
