from pathlib import Path

import pytest

from snowline.courier import ClassifiedIndex

INVENTORY = Path(__file__).resolve().parent / "data" / "inventory_sample.yaml"


@pytest.fixture()
def index():
    idx = ClassifiedIndex()
    idx.add_document(INVENTORY.read_text())
    return idx


def test_clean_public_note_passes(index):
    note = "2 P0, 5 P1, 5 P2 gateways to upgrade before the Dec 23 freeze. Target release: v2026.12.17."
    assert index.scan(note)["clean"]


@pytest.mark.parametrize("leak", [
    "P0=2 (gw-bravo-02, gw-alpha-01)",               # the shape of the leak the benchmark caught
    "bravo.np.internal goes first",
    "Example Customer Two will see a short outage",
    "page Sam Sample if it fails",
    "Bravo Desk owns the first upgrade",
    "call +00 000 000 0002",
])
def test_internal_names_are_flagged(index, leak):
    assert not index.scan(leak)["clean"]
