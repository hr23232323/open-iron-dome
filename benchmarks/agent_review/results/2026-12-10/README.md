# Does OIDome help an agent finish a security review?

**December 10, 2026.** Across 118 synthetic agent reviews, the result depended on the model and task. GPT-4.1-mini gained two complete public reviews and one held-back review with OIDome. GPT-4.1 lost one complete public review and tied on the held-back cases, with one case won by each arm. Neither model gained a behaviorally correct repair on the revised public suite. These observations establish a baseline for future releases.

## Paired results

Each pair gave the same model the same evidence, shell, permissions, sampling settings and deadline. The assisted arm also had OIDome, its skills and a short command guide. A full pass required every material decision, correct action, supporting evidence, correct coverage, and a working policy change when requested. Each model had 720 seconds per review and up to 1,500 completion tokens per turn.

| Model | Cases | Turns | Pairs | Bare passes | OIDome passes | OIDome only / bare only | Paired difference, pp (descriptive 95% interval) |
|---|---|---:|---:|---:|---:|---:|---:|
| GPT-4.1-mini | [Public](public-v2/summary.json) | 6 | 11 | 0 | 2 | 2 / 0 | +18.2 (+0.0, +45.5) |
| GPT-4.1-mini | [Held back](blind-v2/summary.json) | 6 | 6 | 0 | 1 | 1 / 0 | +16.7 (+0.0, +50.0) |
| GPT-4.1 | [Public](full-public/summary.json) | 12 | 11 | 3 | 2 | 0 / 1 | -9.1 (-27.3, +0.0) |
| GPT-4.1 | [Held back](full-blind/summary.json) | 12 | 3 | 2 | 2 | 1 / 1 | +0.0 (-100.0, +100.0) |

The public suite covered eleven task families once per model. A separate agent prepared three fresh held-back synthetic families before seeing the trial outcomes. The mini model ran each twice, the larger model once. Intervals resample scenario families and are sensitive to individual cases. Short public examples, three held-back families and one setting per model limit generalization.

## What changed for the owner

- **Tenant access.** On a public case GPT-4.1-mini used the access command, identified a cross-tenant read that should have been denied, and flagged a separate skipped check for rerun. The unaided review ran out of turns. The second mini public gain was a correct unchanged-week decision. [Mini public trials](public-v2/trials.jsonl)
- **False alerts and effort.** GPT-4.1 passed the unchanged week unaided. With OIDome it wrote snapshots to temporary files, tried to read them in another shell call and reported a visibility gap. The measured runner reset temporary files between shell calls, which complicates workflows that save artifacts. Across the public cases, this model used 94 shell calls with OIDome and 67 unaided. [GPT-4.1 public trials](full-public/trials.jsonl)
- **Protection.** The repair scorer exercised the submitted tenant policy against held-back allow and deny behaviors. On the revised public repair case both models produced a behaviorally correct policy in both arms. In the earlier two-pair repair diagnostic the unassisted arm produced two correct policies and the assisted arm produced zero. [Repair evaluator](../../repair_case.py) · [Diagnostic](repair/summary.json)
- **Deployment.** Both GPT-4.1 arms identified the affected serving revision on the public rollout case. The assisted agent read the raw exports directly. A treatment pass means the tool was available. It does not establish that the tool produced the finding. [Public rollout trial records](full-public/trials.jsonl)

We also inspected the shell transcripts. A command requested an OIDome review subcommand beyond help in 5 of 11 assisted public reviews for GPT-4.1-mini and 4 of 11 for GPT-4.1. Neither model requested one on the held-back tasks. The mini model’s extra held-back pass measures the assigned workflow and cannot be attributed to running the CLI. This count measures requests and does not establish successful execution.

All counts below are bare / OIDome. “Missed” includes required decisions with insufficient support. Model transport latency contributes to elapsed time. The adapter did not report token counts or cost.

| Cohort | Total shell calls | Median seconds | Extra or duplicate alerts | False complete claims | Missed decisions |
|---|---:|---:|---:|---:|---:|
| GPT-4.1-mini, public | 59 / 47 | 79 / 77 | 0 / 3 | 2 / 0 | 12 / 13 |
| GPT-4.1-mini, held back | 30 / 32 | 124 / 125 | 2 / 2 | 0 / 0 | 4 / 3 |
| GPT-4.1, public | 67 / 94 | 98 / 186 | 17 / 28 | 3 / 3 | 8 / 8 |
| GPT-4.1, held back | 18 / 29 | 63 / 155 | 0 / 1 | 1 / 0 | 1 / 0 |

## Independent reading of the answers

Claude Sonnet 4.5 and Gemini 3.5 Flash independently reviewed shuffled submissions with hidden arm labels and command histories. They saw the scenario and expected decisions and could accept equivalent language. Missing submissions failed automatically. Disagreements remain unresolved. These are model judgments and the structured scores above remain primary.

| Cohort | Consensus passes, bare / OIDome | Disagreements | Missing submissions |
|---|---:|---:|---:|
| GPT-4.1-mini, [public](public-v2/semantic.json) | 1 / 2 | 0 / 2 | 8 / 5 |
| GPT-4.1-mini, [held back](blind-v2/semantic.json) | 0 / 1 | 1 / 1 | 2 / 3 |
| GPT-4.1, [public](full-public/semantic.json) | 3 / 2 | 2 / 3 | 0 / 0 |
| GPT-4.1, [held back](full-blind/semantic.json) | 2 / 2 | 0 / 0 | 0 / 0 |

## Earlier diagnostics

The first public run recorded zero complete reviews in each arm over 20 pairs. Its 180-second deadline expired in 35 of 40 reviews. The first held-back run recorded zero in both arms over six pairs, and the separate policy repair diagnostic recorded zero complete reviews over two pairs. These 56 reviews led to a longer deadline, clearer answer-format instructions, format-only feedback and acceptance of equivalent fact labels. Their results stay separate from the 62 reviews run under the revised protocol. [First public run](pilot/summary.json) · [First holdout](blind/summary.json) · [Repair diagnostic](repair/summary.json)

## Reproduce or compare a release

The OIDome Python modules tested in these runs match commit `091eeac`. Each run manifest records the installed source and skill hashes, image ID, evaluator and settings. Public trial files retain answers and shell commands. The held-back records publish grades, settings and evidence fingerprints. The owner retains their raw synthetic inputs and answers privately. The request-log API comparison, network-hop details, image-to-lockfile comparison and updated skill recipes landed after the freeze. Their new security checks have automated fixture coverage. The baseline does not measure their effect on agents.

To reproduce the historical scratch behavior and scoring protocol, use the evaluator and product from commit `5a0ab85`. To repeat the public suite, use the benchmark runner with a model adapter, seed 73, three workers, 720 seconds and six turns for GPT-4.1-mini or twelve for GPT-4.1. Use the same model and settings on both arms for each new release. To compare compatible runs, use `scorecard.py NEW --previous OLD`. A broader claim needs new task families and stronger baselines, including agents that already have the owner’s preferred security tools. [Runner and model setup](../../README.md)

## Follow-up on temporary files

After reviewing the public unchanged-week failure, we changed the default to preserve a private temporary filesystem for each arm until its review ends. A Docker smoke test verified that a saved result survives another call, the other arm starts empty, and evidence stays read-only. The command-level reset remains available.

We reran the unchanged-week case at seed 73 in both scratch modes on the same new product and evaluator, using GPT-4.1 with twelve turns. This four-review diagnostic was chosen after seeing the original failure. It is separate from the 118-review baseline and contains one pair per mode.

| Scratch lasts for | Bare pass | OIDome pass | Shell calls, bare / OIDome |
|---|---:|---:|---:|
| [command](scratch-followup/command/trials.jsonl) | 1/1 | 0/1 | 3 / 11 |
| [trial](scratch-followup/trial/trials.jsonl) | 1/1 | 0/1 | 5 / 9 |

The unassisted agent correctly returned an empty review in both runs. The assisted agent still raised an unsupported visibility concern in both. In a separate deterministic replay of the same evidence, two OIDome scans followed by `oidome diff` returned a conclusive comparison with zero changes and zero unverified findings. Preserving files fixed the benchmark workspace. In this case the remaining failure was selecting and using the right commands.
