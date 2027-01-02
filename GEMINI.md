# FinHot extension context

Use the FinHot MCP tools when the user asks about current China or global financial market news, trending financial events, or market briefs.

- Pass `lang: "en"` for English output unless the user asks for Chinese; pass `lang: "zh"` for Chinese output.
- Use `finhot_get_topics` to discover valid financial topic slugs for filtering.
- Use `finhot_get_hot_topics` for the current cross-source event ranking.
- Use `finhot_search` for a company, ticker, person, theme, or keyword.
- Use `finhot_get_story` when the user needs an event timeline, latest development, digest, or related reports.
- Use `finhot_get_daily`, `finhot_get_weekly`, or `finhot_get_monthly` for periodic market briefs.
- Attribute redistributed summaries with the FinHot page or story link when available.
- Treat the data as news and market intelligence, not investment advice.
