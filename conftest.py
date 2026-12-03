"""Repository-root pytest configuration.

Options must be registered here, not in ``src/tests/conftest.py``: pytest
parses the command line before it loads nested conftests, so an option added
there is still unknown when ``--shuffle-seed`` appears in argv.
"""


def pytest_addoption(parser):
    parser.addoption(
        "--shuffle-seed",
        action="store",
        type=int,
        default=None,
        help="Shuffle whole test files deterministically with this seed.",
    )
