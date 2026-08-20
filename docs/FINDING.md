# Findings

## Finding 1: one organisation, two names for the same sharing policy

The source dimension came out with two rows for Infoblox:

| source_key | org_name | tlp_raw |
|---|---|---|
| 1 | Infoblox | white |
| 2 | Infoblox | clear |

That reads as two sharing policies. There is one. The split is by date:

| tag | events |
|---|---|
| `tlp:white` | 2022-11-09, 2023-08-23, 2024-05-15 |
| `tlp:clear` | 2024-07-29, 2025-08-06, 2026-05-14, 2026-06-29, 2026-07-07 |

The corpus straddles a vocabulary change. FIRST published TLP version 2.0 in August 2022 and
renamed the label. Their announcement is direct: **"TLP:WHITE has become TLP:CLEAR."** CISA's
TLP 2.0 User Guide says the same: **"TLP:CLEAR replaces TLP:WHITE."**

### Why not just collapse it at load

Because the equivalence is asserted less firmly than it first appears.

The TLP 2.0 standard document itself never mentions WHITE. It lists four labels and defines
CLEAR. The "WHITE became CLEAR" statement lives in FIRST's newsroom release and in CISA's
guide, not in the standard.

MISP's own taxonomy, which still ships `tlp:white` for backward compatibility, hedges it in
writing:

> "The version 2.0 of TLP doesn't mention anymore this tag which is most probably compatible
> with new TLP:CLEAR tag."

When the people maintaining the taxonomy write "most probably", a data mart should not assert
certainty and then discard the evidence.

### What the model does instead

Two columns. `tlp_raw` keeps what the source actually published. `tlp` holds the canonical
value, with white mapped to clear at load through an explicit crosswalk.

Analysts group on `tlp` and see one Infoblox. Anyone asking what was literally published can
still find out:

| org_name | canonical | indicators | raw labels seen |
|---|---|---|---|
| Infoblox | clear | 8,591 | white, clear |

### Why this is not a slowly changing dimension

The obvious reflex is Type 2 SCD, versioning the source row with effective dates. That would be
wrong, and wrong in a way that asserts something false.

A Type 2 dimension says the attribute changed on a date. Infoblox's sharing policy did not
change. FIRST's vocabulary changed, globally, in August 2022, and Infoblox adopted the new label
at some point after. Modelling it as a policy change would tell an analyst that Infoblox
tightened or loosened its sharing on 2024-07-29. Nothing of the sort happened.

The right frame is vocabulary normalisation with a crosswalk, which is a different problem with
a different fix.

## Finding 2: no indicator appears in more than one campaign

The overlap query returns nothing. Not a small number. Zero.

- 8,591 indicator rows
- 8,587 distinct values
- maximum campaigns any single value appears in: **1**

The four duplicates are all within a single campaign, and all are URLs where the same page was
recorded more than once:

```
hxxp://www.airxanada.com/43om/          2 rows, 1 campaign
hxxps://flywithukraine.com/             2 rows, 1 campaign
hxxps://www.everyoneukraine.com/        3 rows, 1 campaign
```

### Why this matters

Cross-campaign overlap is the question a threat intel data mart exists to answer. Finding none
is a result about the source, not about the query.

These are curated published IOC releases. Each is a report about a distinct campaign, written
to be self-contained, with the indicators deduplicated before publication. Overlap would mean
the publisher had reported the same infrastructure twice under two names, which a careful
publisher avoids.

So a data mart built only on curated feeds cannot answer the overlap question at all. The
overlap lives between a curated feed and telemetry, or between two publishers who saw the same
campaign. One publisher's own back catalogue is the wrong place to look.

### What is shared, once you stop looking at exact values

Infrastructure preference survives even when indicators do not repeat. Grouping the 8,383
domains by top-level domain:

| TLD | campaigns using it |
|---|---|
| .com | 8 of 8 |
| .cc | 5 |
| .info | 5 |
| .shop | 5 |
| .xyz | 4 |
| .me | 4 |

151 distinct TLDs, and 63 of them appear in more than one campaign.

That is the useful version of the overlap question for this corpus. Exact indicators are
disposable and get rotated. Registration habits are stickier, and they are visible here where
individual domains are not.

## What the schema got right

Both findings came out of the model rather than out of the source files, which is the argument
for building one.

The TLP problem was invisible in the JSON, where each event carries its own tag and nothing
compares them. It became obvious the moment the dimension tried to hold one row per source and
produced two.

The overlap answer needed a self-join on the fact table through the indicator value. Against
the raw files it means loading all eight, building a dictionary, and writing throwaway code
every time the question changes shape.
