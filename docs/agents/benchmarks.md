# Evaluation reference

> **For agents** running experiments or interpreting trial records. [Developer benchmark guide](../guides/benchmarks.md) · [Agent index](README.md)

## Paired reviews

Keep the same evidence, image, model, scratch lifetime, turn budget and scoring contract across arms. Only the treatment receives the package and skills. Record incomplete submissions and turn limits. Preserve the strict score and the executable repair outcome separately. To compare product revisions under one evaluator, pass `--product-ref COMMIT`. [Runner and model transports](../../benchmarks/agent_review/README.md) · [Developer introduction](../guides/benchmarks.md#agent-reviews)

## Historical results

Read each run's manifest, summary and trial rows together. Compare only matching protocols, case hashes and evidence. The first baseline includes diagnostic runs under an earlier protocol. Its scratch-space follow-up is a separate, post-hoc experiment. A pass in the assisted arm establishes availability of OIDome; attribution requires inspecting shell use. [Historical report and reproduction settings](../../benchmarks/agent_review/results/2026-12-10/README.md) · [Developer summary](../guides/benchmarks.md#first-baseline)

## Repair hill climb

Use the frozen panel, candidate order, selected cases and stopping rule from the published protocol. `climb.py` checks both strict assisted passes and the change in gain over bare reviews. Loss of a correct repair or a new false assurance vetoes promotion. Keep runs from an invalid build outside the scored total. [Protocol](../../benchmarks/agent_review/results/fix-hillclimb/protocol.md) · [Recorded promotion decisions](../../benchmarks/agent_review/results/fix-hillclimb/promotion.json) · [Developer summary](../guides/benchmarks.md#repair-hill-climb)

## Request-log memory

Run `.venv/bin/python benchmarks/request-log-memory/check.py dense` from the checkout. The dense fixture measures Python allocations after imports and fixture creation. Report the observed peak with the fixture and its 8 MiB budget. [Evaluator brief](../../benchmarks/request-log-memory/brief.md) · [Developer summary](../guides/benchmarks.md#request-log-memory)
