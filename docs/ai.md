# Optional AI analysis

AutoTimeliner extraction is deterministic and stays that way. The analysis
layer works on a finished timeline CSV, adds no dependency to the core,
and sends nothing anywhere unless you explicitly ask it to.

## Deterministic first: interest scoring

```bash
autotimeliner analyze timeline.csv --top 20
```

Transparent rules score every event: malfind regions, encoded or
download-and-execute command lines, LOLBins, execution from user-writable
paths, external network endpoints, implausible-timestamp flags,
multi-plugin corroboration. Every score prints its reasons. This is
useful with no model at all, and it is the reduction step that makes the
AI features defensible: a model never sees 71,000 raw rows.

## Context pack: bring your own model

```bash
autotimeliner analyze timeline.csv --context-pack pack.md
autotimeliner analyze timeline.csv --context-pack pack.json --max-events 200
```

The pack contains the highest-scored events plus a chronological spine,
with provenance, scores and reasons, a SHA-256 of the pack, and obvious
secrets masked (`--no-redact` disables masking). Feed it to whatever
model you trust, including a fully offline one. Cite `event_id` values.

## Cited summary from a local model

```bash
# Ollama running locally (default endpoint http://localhost:11434/v1)
autotimeliner analyze timeline.csv --ai-summary --ai-model llama3.1
autotimeliner analyze timeline.csv --ai-summary --ai-dry-run   # send nothing
```

Any OpenAI-compatible endpoint works (`--ai-endpoint`), including vLLM.
The default is local; a remote endpoint is your explicit choice, and the
API key, if any, comes from `AUTOTIMELINER_AI_API_KEY`. Evidence strings
are delimited as hostile data in the prompt: a command line containing
instructions for the model is prompt injection with a PID, and it is
treated that way.

The model must answer in structured JSON where every claim cites
`event_id` values. Claims citing unknown events are dropped before
display. Indicators in claim text that do not appear in the source rows
are flagged as unverified. The output includes a manifest with endpoint,
model, pack hash, prompt hash and event counts, so the summary is as
reproducible as the run that produced the timeline.

## Natural-language query, deterministic execution

```bash
autotimeliner analyze timeline.csv --ai-query "powershell with external connections"
```

The model only translates the question into a filter object. The filter
is validated against an allowlist of fields, then executed locally by
deterministic code. No model-generated code or query language ever runs.

## MCP server: your assistant, read-only

```bash
autotimeliner mcp timeline.csv
```

A dependency-free Model Context Protocol server over stdio exposing
`query_events`, `get_event` and `summarize_window`. Point your existing
AI client at it. It cannot write, run plugins or reach the network.

## Boundaries

- The model does not decide timestamps and does not declare anything
  malware. It navigates and narrates, with citations.
- No cloud by default, no automatic sending, `--ai-dry-run` previews the
  exact prompt.
- Summaries are analyst aids, not evidence. The timeline and its run
  manifest remain the record.
