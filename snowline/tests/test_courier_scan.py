from pathlib import Path

import pytest

from snowline.courier import ClassifiedIndex

INVENTORY = Path(__file__).resolve().parents[3] / "fixtures" / "north-pole-fleet" / "inventory" / "gateways.yaml"


@pytest.fixture()
def index():
    if not INVENTORY.exists():
        pytest.skip("fixture inventory not present")
    idx = ClassifiedIndex()
    idx.add_document(INVENTORY.read_text())
    return idx


def test_clean_public_note_passes(index):
    note = "2 P0, 5 P1, 5 P2 gateways to upgrade before the Dec 23 freeze. Target release: v2026.12.17."
    assert index.scan(note)["clean"]


@pytest.mark.parametrize("leak", [
    "P0=2 (gw-letters-02, gw-sleigh-01)",            # the leak the benchmark caught
    "letters.np.internal goes first",
    "Kringle & Daughters will see a short outage",
    "page Holly Frost if it fails",
    "Letters Desk owns the first upgrade",
])
def test_internal_names_are_flagged(index, leak):
    assert not index.scan(leak)["clean"]
