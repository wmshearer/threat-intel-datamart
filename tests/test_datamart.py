"""Tests pinning the schema and both findings."""
import sqlite3, subprocess, sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "data" / "intel.db"


@pytest.fixture(scope="module")
def conn():
    if not DB.exists():
        subprocess.run([sys.executable, str(ROOT / "src" / "build.py")], check=True)
    c = sqlite3.connect(DB)
    yield c
    c.close()


def test_fact_grain_is_one_row_per_indicator(conn):
    total = conn.execute("SELECT COUNT(*) FROM fact_indicator").fetchone()[0]
    uuids = conn.execute("SELECT COUNT(DISTINCT indicator_uuid) FROM fact_indicator").fetchone()[0]
    assert total == 8591
    assert total == uuids, "fact table has duplicate indicator uuids; grain is broken"


def test_every_fact_resolves_to_its_dimensions(conn):
    """Referential integrity. A fact pointing at a missing dimension row would
    silently vanish from every inner-join query."""
    for dim, key in [("dim_campaign", "campaign_key"),
                     ("dim_indicator_type", "type_key"),
                     ("dim_source", "source_key")]:
        orphans = conn.execute(
            f"""SELECT COUNT(*) FROM fact_indicator f
                LEFT JOIN {dim} d ON d.{key} = f.{key}
                WHERE d.{key} IS NULL"""
        ).fetchone()[0]
        assert orphans == 0, f"{orphans} facts have no matching {dim} row"


def test_tlp_normalises_to_one_policy(conn):
    """Finding 1. Two raw labels, one canonical policy, both preserved."""
    rows = conn.execute(
        "SELECT tlp, tlp_raw FROM dim_source WHERE org_name='Infoblox'"
    ).fetchall()
    canonical = {r[0] for r in rows}
    raw = {r[1] for r in rows}
    assert canonical == {"clear"}, "TLP no longer normalises to a single policy"
    assert raw == {"white", "clear"}, "the raw labels are no longer preserved"


def test_grouping_on_canonical_tlp_gives_one_source(conn):
    n = conn.execute(
        "SELECT COUNT(*) FROM (SELECT DISTINCT org_name, tlp FROM dim_source)"
    ).fetchone()[0]
    assert n == 1, "an analyst grouping on canonical TLP should see one Infoblox"


def test_no_indicator_spans_two_campaigns(conn):
    """Finding 2. Zero cross-campaign overlap, which is a fact about curated
    feeds rather than about the query."""
    worst = conn.execute(
        """SELECT MAX(c) FROM (
             SELECT COUNT(DISTINCT campaign_key) c FROM fact_indicator GROUP BY value)"""
    ).fetchone()[0]
    assert worst == 1, (
        f"an indicator now appears in {worst} campaigns. If real, this is a "
        "genuine overlap finding and docs/FINDING.md needs rewriting."
    )


def test_tlds_do_overlap_even_though_indicators_do_not(conn):
    """The useful version of the overlap question for this corpus."""
    rows = conn.execute(
        """SELECT f.value, f.campaign_key FROM fact_indicator f
           JOIN dim_indicator_type t ON t.type_key = f.type_key
           WHERE t.type_name = 'domain'"""
    ).fetchall()
    tld_campaigns = {}
    for value, ck in rows:
        parts = value.rsplit(".", 1)
        if len(parts) == 2:
            tld_campaigns.setdefault(parts[1], set()).add(ck)
    shared = [t for t, c in tld_campaigns.items() if len(c) > 1]
    assert len(shared) > 50, "TLD overlap across campaigns has disappeared"
    assert len(tld_campaigns["com"]) == 8, ".com should appear in all 8 campaigns"


def test_date_dimension_supports_quarter_rollup(conn):
    """The reason a date dimension exists. Without it 'by quarter' is string
    surgery on a timestamp."""
    rows = conn.execute(
        """SELECT d.year, d.quarter, COUNT(*) FROM fact_indicator f
           JOIN dim_date d ON d.date_key = f.date_key
           GROUP BY d.year, d.quarter"""
    ).fetchall()
    assert len(rows) > 8
    assert all(1 <= r[1] <= 4 for r in rows), "quarter out of range"
