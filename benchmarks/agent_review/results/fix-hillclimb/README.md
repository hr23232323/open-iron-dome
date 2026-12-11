# Permission fix hill climb

**96 scored model reviews, 48 matched pairs.** The retained package adds a before/after CI verifier. It caught a broken legitimate catalog read in an executed synthetic app. Three subsequent changes to command discovery, input handling and repair guidance failed the predeclared model promotion gate. [Protocol](protocol.md) · [Machine-readable decisions](promotion.json)

## What the package can verify

The app replay started with a private report and a catalog sharing a permission rule. Tightening that shared rule corrected the report and broke the catalog. The installed CLI returned `needs_changes`. When the catalog retained its required behavior, it returned `verified_for_matrix`. A skipped guard, changed contract, removed test or reused build ID prevents verified closure. Deployment remains a separate question. [Executed app test](../../../../tests/test_e2e_watch_access.py) · [CLI contract](../../../../docs/watch-access.md#verify-a-proposed-permission-fix)

## The three attempts

The selection panel used GPT-4.1-mini and the signed-in Claude CLI. Each model saw a cross-build regression and a shared-grant policy repair. The repair oracle exercised all 32 combinations of role, route and tenant relationship, including behaviors absent from CI. Each candidate had four paired reviews. Score columns are complete bare / assisted reviews.

| Product | Strict passes, bare / assisted | Behaviorally correct policies, bare / assisted | Lost correct assisted repairs | New false assurances |
|---|---:|---:|---:|---:|
| Retained package · [mini](runs/hard-incumbent-0/summary.json) · [Claude](runs/hard-incumbent-1/summary.json) | 2 / 2 | 1 / 2 | – | – |
| Command discovery · [mini](runs/hard-discovery-0/summary.json) · [Claude](runs/hard-discovery-1/summary.json) | 2 / 2 | 1 / 1 | 1 | 0 |
| Baseline input in access · [mini](runs/hard-paired-0/summary.json) · [Claude](runs/hard-paired-1/summary.json) | 2 / 2 | 1 / 1 | 1 | 0 |
| Neighboring app checks · [mini](runs/hard-controls-0/summary.json) · [Claude](runs/hard-controls-1/summary.json) | 1 / 2 | 1 / 1 | 1 | 0 |

The [candidate patches](candidates/) apply individually to `b3cdc3a`. The gate requires an increase in both strict assisted passes and the gain over the matched bare agent. Correct-repair losses and new false assurances veto a promotion. The neighboring-checks candidate gained a point relative to its bare arm because the bare agent lost a pass. Its assisted pass count stayed flat and it lost a correct repair. A tie preserves the incumbent. The sample size supports local product decisions only.

## Model portability

Each cell shows bare / assisted passes on the same cross-build regression at seed 431, one pair per product and model. GPT-4.1 and GPT-4.1-mini also ran the separate single-policy repair, recorded in their run folders. Claude ran through Claude Code 2.1.339 with native tools disabled. The other seven models used OpenRouter through a text-only transport. Each pair had identical access to a network-isolated synthetic shell. The model transports have different sampling and token controls.

| Model | Original package | Retained verifier |
|---|---:|---:|
| GPT-4.1-mini | [0 / 0](runs/base-0/trials.jsonl) | [0 / 0](runs/v1-0/trials.jsonl) |
| GPT-4.1 | [0 / 0](runs/base-1/trials.jsonl) | [0 / 0](runs/v1-1/trials.jsonl) |
| Claude Sonnet 5.5 CLI | [1 / 1](runs/base-2/trials.jsonl) | [1 / 1](runs/v1-2/trials.jsonl) |
| GPT-5.4 | [0 / 0](runs/base-3/trials.jsonl) | [0 / 0](runs/v1-3/trials.jsonl) |
| Gemini 3.5 Flash | [0 / 0](runs/base-4/trials.jsonl) | [0 / 0](runs/v1-4/trials.jsonl) |
| GPT-6.1 Terra | [1 / 1](runs/base-5/trials.jsonl) | [1 / 1](runs/v1-5/trials.jsonl) |
| GPT-6 Luna | [0 / 0](runs/base-6/trials.jsonl) | [1 / 0](runs/v1-6/trials.jsonl) |
| GPT-6.2 Sol | [1 / 1](runs/base-7/trials.jsonl) | [1 / 1](runs/v1-7/trials.jsonl) |

Among strict failures on the retained package, 1 of 4 bare reviews and 1 of 5 assisted reviews named both correct decisions, subjects and actions without an extra decision. This descriptive count omits facts, citations and coverage, which the headline score requires.

## Fresh-seed check

Seed 1907 combined a missing CI guard, an older affected image still allocated serving traffic, and a shared-policy repair. The image case grades both the CI comparison and the revision-to-image finding. Each model and product ran all three. The fresh seed and two additional task families were kept outside candidate selection. The families were authored within this project.

| Model | Original strict passes, bare / assisted | Retained strict passes, bare / assisted | Original correct repairs, bare / assisted | Retained correct repairs, bare / assisted |
|---|---:|---:|---:|---:|
| GPT-4.1 | [1 / 0](runs/validation-original-1/summary.json) | [1 / 0](runs/validation-incumbent-1/summary.json) | 1 / 0 | 1 / 0 |
| Claude Sonnet 5.5 CLI | [2 / 2](runs/validation-original-2/summary.json) | [2 / 2](runs/validation-incumbent-2/summary.json) | 1 / 1 | 1 / 1 |

None of the 20 assisted reviews of the retained package requested the new verifier by name with a matrix argument. This count describes observable shell use. The CLI integration tests measure its behavior when invoked.

## Reproduction and limitations

The scorer requires every material decision, raw sources, facts and coverage. Repair correctness is also reported separately. An agent can read raw artifacts in either arm, and tool availability alone cannot establish that it used the new verifier. Synthetic cases, one seed per comparison and small model samples leave real-app generalization open. Turn limits count as failures. The benchmark adapter did not report billing for the OpenRouter runs.

Use the current evaluator and `--product-ref d34a661` for the original product or `--product-ref b3cdc3a` for the retained verifier. Each run includes its exact image, prompts/protocol fingerprint, measured module hashes, settings, model answers and shell commands. Use the same runtime and model configuration on both sides. The standard-library implementation adds no Hillclimb dependency. [Runner](../../README.md) · [Hillclimb method](https://hillclimb.sh/)

An initial wiring error left the new CLI module unimported. Two two-case GPT-4.1-family runs used that invalid build (eight model reviews). They were excluded from scores and the stopping count. The corrected build passed the CLI smoke check and full repository suite. [Excluded runs](excluded.json)
