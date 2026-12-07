"""The committed migration numbers must be contiguous.

``validate_migration_order`` refuses a gap unless the missing number is already
recorded as applied -- which is exactly the state a fresh database never has.
Pruning a migration file out of the series therefore left every new install
unable to migrate at all (``Gap in pending migration version sequence``) while
long-lived databases stayed green, because they still carry the applied row.
This scans the real directory so the next prune is caught here instead.
"""

import re
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parents[2] / "core" / "migrations" / "migrations"


def test_committed_migration_numbers_have_no_gaps():
    numbers = sorted(
        int(match.group(1))
        for path in MIGRATIONS.glob("*.py")
        if (match := re.match(r"^(\d+)_", path.name))
    )

    assert numbers, f"no migration files found under {MIGRATIONS}"
    missing = [
        number
        for number in range(numbers[0], numbers[-1] + 1)
        if number not in set(numbers)
    ]

    assert not missing, (
        "migration numbers missing from the committed series: "
        f"{missing}. Add a bridge migration (see 031_custom_status_bridge.py) "
        "rather than leaving the gap: a fresh database cannot migrate over it."
    )
