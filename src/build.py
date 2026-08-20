"""
Turn MISP campaign exports into a dimensional model an analyst can query.

The source is 8 MISP events from Infoblox, 8,591 indicators, already used by
the signal-stitching project in this portfolio. That project resolved entities
across sources. This one asks a different question: what shape should the data
be in so that an analyst can answer questions nobody anticipated?

Why a star schema here, when the sql-threat-hunting project deliberately used
one flat wide table:

  Raw telemetry is high volume, schema-unstable, and queried by machines. Flat
  wins. Panther and Matano both do this.

  Curated intelligence is low volume, schema-stable, and queried by humans who
  did not write the schema. An indicator has a type, a campaign, a source and
  a date, and those are exactly dimensions. An analyst asking "which campaigns
  used registrar X in Q3" should not have to know how the JSON nested.

The two projects disagree on purpose, and the reason is the volume and the
audience, not fashion.

Grain of the fact table: one row per indicator observation. That is the
smallest thing worth counting, and every question here rolls up from it.
"""

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = Path("/home/kali/director/projects/signal-stitching/data/campaigns")
DB = ROOT / "data" / "intel.db"

SCHEMA = """
DROP TABLE IF EXISTS fact_indicator;
DROP TABLE IF EXISTS dim_campaign;
DROP TABLE IF EXISTS dim_indicator_type;
DROP TABLE IF EXISTS dim_source;
DROP TABLE IF EXISTS dim_date;

-- Dimensions first. Each answers "what kind of thing is this", and each is
-- small enough that a human can read the whole table.

CREATE TABLE dim_campaign (
    campaign_key   INTEGER PRIMARY KEY,
    campaign_uuid  TEXT UNIQUE NOT NULL,
    campaign_name  TEXT NOT NULL,
    threat_level   INTEGER,          -- MISP threat_level_id, 1 high to 4 undefined
    analysis_state INTEGER,          -- 0 initial, 1 ongoing, 2 complete
    published      INTEGER,
    event_date     TEXT
);

CREATE TABLE dim_indicator_type (
    type_key    INTEGER PRIMARY KEY,
    type_name   TEXT UNIQUE NOT NULL,   -- domain, url, ip-dst, sha256, email-src
    type_class  TEXT NOT NULL           -- network, file, identity: the grouping an analyst thinks in
);

-- Sharing restriction lives here because it is a property of the source, not
-- of the indicator.
--
-- Two columns for TLP, not one, and the reason is a real problem in this
-- corpus. The events straddle a vocabulary change: the three oldest are
-- tagged tlp:white, the five newest tlp:clear. FIRST renamed the label in TLP
-- version 2.0, published August 2022, and their newsroom put it plainly:
-- "TLP:WHITE has become TLP:CLEAR." CISA's user guide agrees: "TLP:CLEAR
-- replaces TLP:WHITE."
--
-- So it is one sharing policy wearing two names, and a dimension keyed on the
-- raw string invents a second Infoblox that does not exist.
--
-- But collapsing white into clear at load and forgetting is also wrong. The
-- TLP 2.0 standard document itself never says the two are equivalent; that
-- comes from FIRST's newsroom and from CISA, not the standard. MISP's own tlp
-- taxonomy hedges it: "The version 2.0 of TLP doesn't mention anymore this
-- tag which is most probably compatible with new TLP:CLEAR tag." When the
-- people who maintain the taxonomy say "most probably", a data mart should
-- not assert certainty.
--
-- So: tlp_raw keeps what the source actually said, tlp keeps the canonical
-- value for grouping and reporting. Analysts join on tlp. Anyone asking what
-- Infoblox literally published can still find out.
CREATE TABLE dim_source (
    source_key   INTEGER PRIMARY KEY,
    org_name     TEXT NOT NULL,
    tlp          TEXT,                  -- canonical, used for grouping
    tlp_raw      TEXT,                  -- verbatim from the source, for lineage
    UNIQUE(org_name, tlp_raw)
);

-- A date dimension is the one piece of denormalisation that always pays for
-- itself. Without it every time question becomes string surgery on a
-- timestamp, and "which quarter" is not expressible at all.
CREATE TABLE dim_date (
    date_key   INTEGER PRIMARY KEY,     -- YYYYMMDD
    full_date  TEXT NOT NULL,
    year       INTEGER NOT NULL,
    quarter    INTEGER NOT NULL,
    month      INTEGER NOT NULL,
    day        INTEGER NOT NULL,
    weekday    INTEGER NOT NULL,        -- 0 Monday
    is_weekend INTEGER NOT NULL
);

-- The fact table. Narrow on purpose: keys out to the dimensions, plus the
-- few things that are genuinely measurements of this observation.
CREATE TABLE fact_indicator (
    indicator_key   INTEGER PRIMARY KEY,
    indicator_uuid  TEXT UNIQUE NOT NULL,
    campaign_key    INTEGER NOT NULL REFERENCES dim_campaign(campaign_key),
    type_key        INTEGER NOT NULL REFERENCES dim_indicator_type(type_key),
    source_key      INTEGER NOT NULL REFERENCES dim_source(source_key),
    date_key        INTEGER          REFERENCES dim_date(date_key),
    value           TEXT NOT NULL,
    category        TEXT,
    to_ids          INTEGER,           -- is this meant to be fed to a detection system
    first_seen      TEXT,
    value_length    INTEGER,           -- cheap measure, useful for DGA-shaped questions
    label_count     INTEGER            -- dots in a domain, null for other types
);

CREATE INDEX idx_fact_campaign ON fact_indicator(campaign_key);
CREATE INDEX idx_fact_type     ON fact_indicator(type_key);
CREATE INDEX idx_fact_date     ON fact_indicator(date_key);
CREATE INDEX idx_fact_value    ON fact_indicator(value);
"""

# Vocabulary crosswalk for TLP labels.
#
# This is the standard fix for source-system value drift: normalise at load,
# keep the raw value for lineage. It is deliberately NOT a slowly changing
# dimension, because Infoblox's sharing policy did not change on any date. The
# label FIRST publishes changed, globally, in August 2022. Modelling it as a
# policy change over time would assert something untrue.
#
# Sources: first.org/newsroom/releases/20220805 ("TLP:WHITE has become
# TLP:CLEAR"), CISA TLP 2.0 User Guide ("TLP:CLEAR replaces TLP:WHITE"),
# MISP misp-taxonomies tlp/machinetag.json (keeps white "for backward
# compatibility which are no more validated by FIRST SIG").
TLP_CANONICAL = {
    "white": "clear",     # TLP 1.0 name for the same thing
    "clear": "clear",
    "green": "green",
    "amber": "amber",
    "amber+strict": "amber+strict",
    "red": "red",
}

# Which class each MISP type belongs to. Analysts ask "show me the network
# indicators", not "show me the domain, url, ip-dst and hostname rows".
TYPE_CLASS = {
    "domain": "network",
    "hostname": "network",
    "url": "network",
    "ip-dst": "network",
    "ip-src": "network",
    "sha256": "file",
    "sha1": "file",
    "md5": "file",
    "filename": "file",
    "email-src": "identity",
    "email-dst": "identity",
}


def date_key_from(value):
    """MISP gives several time formats. Return YYYYMMDD or None.

    Returning None rather than guessing matters: a fabricated date would flow
    into every time-based rollup and be impossible to spot later.
    """
    if not value:
        return None
    text = str(value)
    # epoch seconds
    if text.isdigit() and len(text) >= 9:
        try:
            dt = datetime.fromtimestamp(int(text), tz=timezone.utc)
            return int(dt.strftime("%Y%m%d"))
        except (ValueError, OSError):
            return None
    # ISO-ish date
    try:
        return int(datetime.fromisoformat(text[:10]).strftime("%Y%m%d"))
    except ValueError:
        return None


def populate_dim_date(conn, date_keys):
    rows = []
    for dk in sorted(k for k in date_keys if k):
        dt = datetime.strptime(str(dk), "%Y%m%d")
        rows.append((
            dk, dt.strftime("%Y-%m-%d"), dt.year, (dt.month - 1) // 3 + 1,
            dt.month, dt.day, dt.weekday(), 1 if dt.weekday() >= 5 else 0,
        ))
    conn.executemany(
        "INSERT INTO dim_date VALUES (?,?,?,?,?,?,?,?)", rows
    )
    return len(rows)


def build():
    if not SOURCE.exists():
        print(f"source not found: {SOURCE}", file=sys.stderr)
        return 1

    DB.parent.mkdir(exist_ok=True)
    if DB.exists():
        DB.unlink()
    conn = sqlite3.connect(DB)
    conn.executescript(SCHEMA)

    type_keys = {}
    source_keys = {}
    date_keys = set()
    facts = []

    files = sorted(SOURCE.glob("*.json"))
    for campaign_key, path in enumerate(files, start=1):
        event = json.loads(path.read_text())["Event"]

        org = (event.get("Orgc") or {}).get("name") or "unknown"
        tlp = next(
            (t["name"].split(":", 1)[1] for t in event.get("Tag", [])
             if t.get("name", "").startswith("tlp:")),
            None,
        )
        # Normalise at load, keep the raw. See TLP_CANONICAL for why.
        tlp_canon = TLP_CANONICAL.get((tlp or "").lower(), tlp)
        source_key = source_keys.setdefault(
            (org, tlp_canon, tlp), len(source_keys) + 1)

        conn.execute(
            "INSERT INTO dim_campaign VALUES (?,?,?,?,?,?,?)",
            (campaign_key, event["uuid"], event.get("info", ""),
             int(event.get("threat_level_id") or 0) or None,
             int(event.get("analysis") or 0),
             1 if event.get("published") else 0,
             event.get("date")),
        )

        for attr in event.get("Attribute", []):
            tname = attr.get("type") or "unknown"
            if tname not in type_keys:
                type_keys[tname] = len(type_keys) + 1

            dk = date_key_from(attr.get("first_seen") or attr.get("timestamp"))
            if dk:
                date_keys.add(dk)

            value = attr.get("value") or ""
            facts.append((
                attr.get("uuid"), campaign_key, type_keys[tname], source_key, dk,
                value, attr.get("category"),
                1 if attr.get("to_ids") else 0,
                attr.get("first_seen"),
                len(value),
                value.count(".") + 1 if tname in ("domain", "hostname") else None,
            ))

    for tname, key in type_keys.items():
        conn.execute(
            "INSERT INTO dim_indicator_type VALUES (?,?,?)",
            (key, tname, TYPE_CLASS.get(tname, "other")),
        )
    for (org, tlp_canon, tlp_raw), key in source_keys.items():
        conn.execute(
            "INSERT INTO dim_source VALUES (?,?,?,?)",
            (key, org, tlp_canon, tlp_raw))

    n_dates = populate_dim_date(conn, date_keys)

    conn.executemany(
        """INSERT INTO fact_indicator
           (indicator_uuid, campaign_key, type_key, source_key, date_key,
            value, category, to_ids, first_seen, value_length, label_count)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        facts,
    )
    conn.commit()

    print(f"  campaigns: {len(files)}")
    print(f"  indicator types: {len(type_keys)}")
    print(f"  sources: {len(source_keys)}")
    print(f"  dates: {n_dates}")
    print(f"  facts: {len(facts):,}")
    conn.close()
    print(f"\n-> {DB}")
    return 0


if __name__ == "__main__":
    raise SystemExit(build())
