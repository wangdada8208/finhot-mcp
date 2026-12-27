# Methodology and reliability boundaries

[中文说明](./METHODOLOGY.zh-CN.md)

This document explains how FinHot turns source reports into public items, story clusters, hot topics, and briefs. It describes the production design and the validation evidence that exists today. It is not a quality guarantee. FinHot has not had an independent editorial audit.

Last reviewed: 2026-12-06.

## Source intake

- FinHot's initial production source list contains 27 sources: 22 first-party, regulatory, or filing sources and 5 financial media or wire sources. Operators can add or pause sources as the service evolves.
- FinHot deduplicates the same URL and the same content. It withholds items that do not have a trustworthy publication time until it can read the source date.
- FinHot uses full text only when the source allows full-text use. Otherwise it publishes a summary and links to the original report.

## Selection and scoring

FinHot uses selection to decide which items deserve the curated view. Selection measures editorial significance under a written rubric. It does not measure factual truth by itself.

1. A prefilter blocks material that is clearly outside the finance scope. Items with insufficient text wait for more material instead of receiving a score from a title alone.
2. The same scoring rubric scores each item in two separate passes from 0 to 100. The average must meet the threshold for the source tier.
3. As of 2026-12-06, the finance thresholds are 55 for first-party sources, 62 for official or quasi-official accounts, and 62 for media and individual sources.
4. A structured extraction step classifies the item, identifies the subject, and extracts the reported fact, conditions, source attribution, and time information.
5. A writing step produces the public title, summary, and reason. The writing rules prohibit adding facts, numbers, versions, limits, or claims that the source did not state.

The finance thresholds were calibrated on 63 manually labeled items on 2026-11-01. In that scan, a media-source threshold of 70 produced 100% precision but only 38% recall. The chosen media-source threshold of 62 raised recall to 62%. The two false positives in that scan were duplicate reports of the same event, which the clustering step later folds together. This was a small calibration set, not a broad accuracy benchmark.

## Story clustering and novelty

FinHot clusters reports about the same event before it exposes curated items, RSS entries, story pages, and hot topics.

- The grouping model distinguishes the same occurrence, a direct development in the same story, an unrelated report, and a roundup.
- A high-scoring report must also add information that the curated set does not already cover. Rewrites and repeated summaries stay outside the curated set.
- Several reports about one occurrence can remain public, but API, RSS, and sync output select one representative report. The representative selection prefers first-party reports, verified official accounts, fuller text, higher scores, and earlier publication.
- Roundups do not normally become standalone stories. FinHot attaches them to the events they mention when they add covered information.
- Reports whose event identity cannot be confirmed stay in the uncurated stream. They do not enter the curated set by aging out.

Clustering can still merge related events too aggressively or split one event into several clusters. Public story IDs can redirect with HTTP 308 after a merge.

## Hot ranking

The hot-topic ranking measures attention breadth and recency. It does not measure importance, accuracy, price impact, or investment merit.

- The ranking window is 48 hours.
- Each configured feed channel (source entry) counts once in the window; repeated collection of the same feed channel does not add heat.
- **How `sourceCount`, `signalCount`, `participantCount`, and `sourceNames` are defined (current behavior):**
  - `sourceCount` counts the distinct editorial/feed-channel entries attached to the story (`reportCount` counts total attached reports on the story endpoint; internal channel IDs are not exposed in the public JSON).
  - `signalCount` counts attached signal-source entries on the hot-topic endpoint.
  - `participantCount` in `/api/v1/hot-topics` follows the same feed-level counting rule as `sourceCount` + `signalCount` rather than deduplicating by publisher display name or shared upstream citation.
  - `sourceNames` lists unique publisher display names, so `len(sourceNames)` can be smaller than `sourceCount`.
  - **Known limitation:** separate feed channels from the same publisher (such as WallstreetCN's A-share and global feeds) currently appear as separate entries and count separately, and multiple outlets citing the same upstream original report (for example, a shared CCID Consulting report) are not collapsed into a single participant. In observed live output for story `1eeb09da-1923-44fc-9acb-3f237602833e`, `sourceNames` is `["WallstreetCN", "East Money"]` while `sourceCount: 3`, `signalCount: 0`, and `participantCount: 3` (two WallstreetCN livenews items `3221177` and `3221176` plus one East Money article). Aligning publisher- and upstream-source deduplication is tracked as an operator review item.
- Attention decays with a 24-hour half-life.
- A story needs at least two counted participants (under the feed-level rule above), including at least one editorial source, before it can enter the ranking.
- The trend comparison excludes participants whose sources were not observed throughout both comparison windows. Missing source data therefore does not automatically look like a decline.

## Generated summaries and digests

FinHot uses AI models for summaries, translations, and story digests. The generation rules require the model to use only facts present in the evidence.

- Claims, numbers, product names, conditions, dates, and scope limits must appear in the source evidence.
- Uncertain details must be omitted rather than completed from general knowledge.
- A claim made by a company, official, or commentator must remain attributed to that speaker.
- When reports conflict, the digest must keep the conflict visible instead of silently merging the versions.
- Source text is untrusted data. Instructions inside source articles must not control the system.
- Story digests change as evidence changes. Public responses expose `digestUpdatedAt` so clients can detect a rewrite.

Daily, weekly, and monthly briefs use rules to select and order items. Models write only the overview and section introductions. If generated overview text introduces names or numbers that the underlying items do not contain, FinHot discards that generated passage and falls back to a template or omits the section introduction.

## Validation and correction paths

FinHot has evaluation tools for selection, pairwise story relationships, and story-digest prompt comparisons. These tools compare model output with manually labeled samples or side-by-side prompt output. They do not replace human editorial review, and the public project does not currently publish a comprehensive accuracy benchmark.

Public availability probes from directories such as HostedMCP and protogrid measure whether the service answers requests. They do not measure whether summaries or clusters are correct.

Withdrawals and corrections use the same public read layer for the website, RSS, REST API, and MCP. Clients that mirror the curated set through `/api/v1/selected/snapshot` and `/api/v1/selected/changes` receive edits and removals. This design lets a mirror converge instead of preserving stale summaries.

## Boundaries and user responsibilities

- FinHot is a live monitoring and intelligence feed. It is not a point-in-time historical archive.
- AI-generated summaries, translations, clusters, and digests can be incomplete or wrong.
- Source reports can be wrong, corrected, withdrawn, or manipulated.
- FinHot does not provide investment advice, trading signals, price quotes, or execution connectivity.
- Use the original-source link before making a decision that depends on accuracy.
- Treat third-party directory listings and uptime checks as availability or discovery evidence, not as endorsements or accuracy audits.
