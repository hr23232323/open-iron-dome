# Read the benchmarks

> **For developers** weighing the evidence behind OIDome. [Agent reproduction and scoring reference](../agents/benchmarks.md) · [All guides](../README.md)

## Agent reviews

Give the same model the same synthetic task twice. Both agents get a shell and the raw evidence. One also gets OIDome. A complete review needs the right owner decision, supporting facts, source files and an accurate account of coverage. Repair tasks also run a proposed policy through behavioral checks. [Agent run protocol](../../benchmarks/agent_review/README.md)

## First baseline

GPT-4.1-mini used OIDome to identify a cross-tenant permission error and a skipped test. GPT-4.1 had more trouble on an unchanged week. The 118-review baseline and four follow-up reviews are published separately so you can see where tool use helped and where it cost effort. [Original results](../../benchmarks/agent_review/results/2026-12-10/README.md) · [Agent replay notes](../agents/benchmarks.md#historical-results)

## Repair hill climb

One private report and one public catalog shared a grant. Tightening the grant could fix the report while breaking the catalog. Across 96 scored reviews, three proposed improvements failed the promotion gate. On the selection panel, the retained package produced two behaviorally correct repairs in two assisted attempts; each challenger produced one. These are small synthetic samples. [Results by model](../../benchmarks/agent_review/results/fix-hillclimb/README.md) · [Agent promotion rules](../agents/benchmarks.md#repair-hill-climb)

## Request-log memory

CI also checks how much memory the CLI allocates on a dense synthetic request export. That check protects developers running it on small machines. Its budget applies to the measured fixture and excludes interpreter startup. [Agent fixture and measurement contract](../../benchmarks/request-log-memory/brief.md)
