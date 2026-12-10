"""The slowmode range and preset list live in one shared constants module.

Guards against a preset drifting outside the accepted range (or a schema
bound drifting away from the presets) now that the API schemas, the feature
route and the channel handler all validate against the same definition.
"""

from src.core.servers.slowmode import (
    SLOWMODE_MAX_SECONDS,
    SLOWMODE_MIN_SECONDS,
    SLOWMODE_PRESETS,
)


def test_preset_list_is_the_documented_choice_set():
    assert [seconds for _label, seconds in SLOWMODE_PRESETS] == [
        0,
        5,
        10,
        30,
        60,
        300,
        900,
        3600,
    ]
    assert [label for label, _seconds in SLOWMODE_PRESETS] == [
        "Off",
        "5 seconds",
        "10 seconds",
        "30 seconds",
        "1 minute",
        "5 minutes",
        "15 minutes",
        "1 hour",
    ]


def test_presets_are_unique_ordered_and_inside_the_accepted_range():
    labels = [label for label, _seconds in SLOWMODE_PRESETS]
    seconds = [value for _label, value in SLOWMODE_PRESETS]

    assert len(set(labels)) == len(labels)
    assert len(set(seconds)) == len(seconds)
    assert seconds == sorted(seconds)
    assert seconds[0] == SLOWMODE_MIN_SECONDS
    assert all(
        SLOWMODE_MIN_SECONDS <= value <= SLOWMODE_MAX_SECONDS for value in seconds
    )
    assert all(label.strip() for label in labels)


def test_range_is_the_six_hour_ceiling():
    assert SLOWMODE_MIN_SECONDS == 0
    assert SLOWMODE_MAX_SECONDS == 6 * 60 * 60


def test_api_schema_and_route_reuse_the_shared_range():
    from src.api.routes.features.slowmode import MAX_SLOWMODE_SECONDS
    from src.api.schemas.channels import ChannelCreateRequest
    from src.api.schemas.servers import ChannelUpdateRequest

    assert MAX_SLOWMODE_SECONDS == SLOWMODE_MAX_SECONDS

    for model in (ChannelCreateRequest, ChannelUpdateRequest):
        metadata = model.model_fields["slowmode_seconds"].metadata
        assert any(
            getattr(item, "ge", None) == SLOWMODE_MIN_SECONDS for item in metadata
        )
        assert any(
            getattr(item, "le", None) == SLOWMODE_MAX_SECONDS for item in metadata
        )
