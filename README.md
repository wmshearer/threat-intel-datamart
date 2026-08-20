# Threat intel data mart

A star schema over 8 published MISP campaign exports from Infoblox, 8,591 indicators. The
question is not "can I write a schema". It is whether an analyst can answer something nobody
anticipated without reshaping the data first.

## Run it

```bash
python3 src/build.py              # MISP JSON -> star schema
python3 -m pytest tests/ -q       # 7 tests
sqlite3 -header -column data/intel.db < sql/analyst_questions.sql
```

## Why a star schema here, when the sibling project used a flat table

The [SQL threat hunting](../sql-threat-hunting) project deliberately used one wide flat table,
because that is what Panther and Matano do with raw telemetry. This project does the opposite,
on purpose.

| | raw telemetry | curated intelligence |
|---|---|---|
| volume | high | low |
| schema | unstable, source-specific | stable |
| queried by | machines, then analysts | analysts who did not write it |
| shape that wins | flat and wide | dimensional |

An indicator has a type, a campaign, a source and a date. Those are dimensions. An analyst
asking "which campaigns used .shop domains in 2025" should not need to know how the JSON nested.

## What it found

**One organisation showed up as two sources.** The corpus straddles FIRST's TLP 2.0 rename, so
older events are tagged `tlp:white` and newer ones `tlp:clear`. That is one sharing policy with
two names, and a dimension keyed on the raw string invents a second Infoblox.

Collapsing it silently is also wrong. The TLP 2.0 standard never mentions WHITE, and MISP's own
taxonomy hedges the equivalence as "most probably compatible". So the model keeps both: `tlp_raw`
for lineage, `tlp` canonical for grouping.

This is vocabulary normalisation with a crosswalk, not a slowly changing dimension. A Type 2
dimension would assert that Infoblox changed its sharing policy on a date. It did not. FIRST
changed a label.

**No indicator appears in more than one campaign.** 8,587 distinct values out of 8,591 rows, and
the maximum any value appears in is one campaign. Cross-campaign overlap is the question a
threat intel mart exists for, and this corpus cannot answer it, because curated feeds are
deduplicated before publication. Overlap lives between a feed and telemetry, or between two
publishers, not inside one publisher's back catalogue.

What does overlap is infrastructure preference. 151 distinct TLDs across the domains, 63 of them
in more than one campaign, `.com` in all eight. Exact indicators get rotated. Registration habits
are stickier.

Full write-ups in [docs/FINDING.md](docs/FINDING.md).

## The model

```
fact_indicator          one row per indicator observation
  -> dim_campaign       which report it came from, threat level, analysis state
  -> dim_indicator_type domain/url/ip/hash/email, plus the class an analyst thinks in
  -> dim_source         org, canonical TLP, raw TLP
  -> dim_date           year, quarter, month, weekday
```

Measures stored on the fact row: `value_length` and `label_count`, so a shape question about
domains needs no parsing at query time.

## Data

8 MISP events from Infoblox, TLP:CLEAR, already used by the signal-stitching project in this
portfolio. Read from that project rather than copied, so there is one copy and no chance of
drift.
