-- Five questions an analyst would actually ask, each one query.
--
-- The test of a dimensional model is not whether it looks tidy. It is whether
-- a question nobody anticipated can be answered without reshaping anything.
-- Each of these joins the fact table to whichever dimensions the question
-- needs and stops. None of them touch the source JSON.
--
-- Run one at a time:
--   sqlite3 -header -column data/intel.db "<paste a query>"

-- ---------------------------------------------------------------------------
-- Q1. What is in each campaign, and how varied is it?
--
-- A campaign built from one indicator type is a different kind of reporting
-- than one that spans network, file and identity. That distinction is
-- invisible in the raw JSON and obvious here.
-- ---------------------------------------------------------------------------
SELECT
    c.campaign_name,
    c.event_date,
    COUNT(*)                                   AS indicators,
    COUNT(DISTINCT t.type_name)                AS distinct_types,
    COUNT(DISTINCT t.type_class)               AS distinct_classes,
    GROUP_CONCAT(DISTINCT t.type_class)        AS classes
FROM fact_indicator f
JOIN dim_campaign c       ON c.campaign_key = f.campaign_key
JOIN dim_indicator_type t ON t.type_key     = f.type_key
GROUP BY c.campaign_key
ORDER BY indicators DESC;


-- ---------------------------------------------------------------------------
-- Q2. Which indicators appear in more than one campaign?
--
-- Overlap is the question threat intel exists to answer, and it is a
-- self-join on the fact table through the value. In the raw JSON this means
-- loading every file and building a dictionary.
-- ---------------------------------------------------------------------------
SELECT
    f.value,
    t.type_name,
    COUNT(DISTINCT f.campaign_key)      AS campaigns,
    GROUP_CONCAT(DISTINCT c.campaign_name) AS seen_in
FROM fact_indicator f
JOIN dim_campaign c       ON c.campaign_key = f.campaign_key
JOIN dim_indicator_type t ON t.type_key     = f.type_key
GROUP BY f.value, t.type_key
HAVING COUNT(DISTINCT f.campaign_key) > 1
ORDER BY campaigns DESC, f.value;


-- ---------------------------------------------------------------------------
-- Q3. How does reporting volume move over time?
--
-- This is the query the date dimension exists for. Without it, "by quarter"
-- is string surgery on a timestamp. With it, it is a GROUP BY.
-- ---------------------------------------------------------------------------
SELECT
    d.year,
    d.quarter,
    COUNT(*)                        AS indicators,
    COUNT(DISTINCT f.campaign_key)  AS campaigns,
    SUM(f.to_ids)                   AS detection_ready
FROM fact_indicator f
JOIN dim_date d ON d.date_key = f.date_key
GROUP BY d.year, d.quarter
ORDER BY d.year, d.quarter;


-- ---------------------------------------------------------------------------
-- Q4. Which domains look algorithmically generated?
--
-- value_length and label_count are measures stored on the fact row, so a
-- shape question needs no parsing at query time. Long, many-label domains
-- with high entropy are the classic DGA profile.
--
-- This is a rough screen, not a DGA classifier. The ioc-investigation-tool
-- project in this portfolio does the real scoring, and it found that .arpa
-- reverse-DNS names look algorithmic without being malicious.
-- ---------------------------------------------------------------------------
SELECT
    c.campaign_name,
    f.value,
    f.value_length,
    f.label_count
FROM fact_indicator f
JOIN dim_campaign c       ON c.campaign_key = f.campaign_key
JOIN dim_indicator_type t ON t.type_key     = f.type_key
WHERE t.type_name = 'domain'
  AND f.value_length > 30
  AND f.label_count >= 3
ORDER BY f.value_length DESC
LIMIT 25;


-- ---------------------------------------------------------------------------
-- Q5. What can actually be republished?
--
-- Sharing restriction is a property of the source, not the indicator, which
-- is exactly why it belongs in a dimension. An analyst preparing an external
-- report needs this before anything else, and getting it wrong has
-- consequences that a wrong DGA score does not.
-- ---------------------------------------------------------------------------
SELECT
    s.org_name,
    s.tlp                        AS tlp_as_published,
    COUNT(*)                     AS indicators,
    COUNT(DISTINCT f.campaign_key) AS campaigns,
    MIN(c.event_date)            AS earliest,
    MAX(c.event_date)            AS latest
FROM fact_indicator f
JOIN dim_source s   ON s.source_key   = f.source_key
JOIN dim_campaign c ON c.campaign_key = f.campaign_key
GROUP BY s.source_key
ORDER BY indicators DESC;
