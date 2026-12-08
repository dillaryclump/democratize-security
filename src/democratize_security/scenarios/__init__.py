"""Contract v6 scenarios (ADR 0008): users, memberships and roles.

`fixture.py`, `verify.py` and the reference apps are standalone so scenario task
trees can copy them byte-for-byte, as the M4 pilot's are. Protocols v4 and v5
and the pilot's sources are unchanged.
"""

from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = ("plain", "protected")


def reference(fixture: str) -> bytes:
    """The complete v6 reference app for a fixture variant."""
    if fixture not in FIXTURES:
        raise ValueError(f"fixture must be one of {FIXTURES}")
    return (HERE / f"reference_{fixture}.py").read_bytes()
