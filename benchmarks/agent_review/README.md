# Does OIDome help the agent?

> **Agent reference** for the paired evaluation runner. [Developer guide](../../docs/guides/benchmarks.md#agent-reviews) · [Agent index](../../docs/agents/README.md)

Run the same text model, acting through a shell, on the same synthetic app twice. Both runs get stock Python, a shell, raw files and the same fake provider CLI. One also gets OIDome and its skills. The primary outcome is the fraction of owner reviews with every material decision, action, supporting fact and evidence source correct, including the coverage judgment. A policy repair also has to pass behavioral checks.

The [December 10 benchmark report](results/2026-12-10/README.md) gives the results of 118 model reviews, including the initial diagnostics, paired results and independent readings of submitted answers.

## Try the rollout locally

The public cases can also generate disposable evidence for a human or an existing coding agent. This example prints the owner request, then reviews the traffic allocations and image digest. Use a new output directory.

```sh
uv run python benchmarks/agent_review/example.py rollout --out /tmp/oidome-rollout
uv run oidome deployment --service /tmp/oidome-rollout/service.json \
  --revisions /tmp/oidome-rollout/revisions.json \
  --image-scan /tmp/oidome-rollout/image-scan.json
```

## Run a pair

Use this checkout's development environment and a local Docker daemon. The model adapter receives only messages from the evaluator. The example adapter calls an already-running OpenAI-compatible text model on loopback port 8080 (`OIDOME_BENCH_MODEL_PORT` overrides it). Use the model ID served by that endpoint.

```sh
docker pull python:3.13-bookworm
uv run python benchmarks/agent_review/bench.py --model YOUR_MODEL \
  --adapter benchmarks/agent_review/local_model.py --out /tmp/oidome-trials \
  --seeds 17 60 --cases audience denied repo rollout repair

uv run python benchmarks/agent_review/scorecard.py /tmp/oidome-trials
```

Use a fresh output directory. Select another text-only model transport with `--adapter EXECUTABLE`. It reads one OpenAI-compatible chat completion request from stdin and returns the response to stdout. With no adapter, each model request is a line on stdout and each response a line on stdin. Keep tool execution in the evaluator. Synthetic messages can go to the chosen model provider. OIDome never contacts it.

Each arm gets its own network-isolated container, read-only case files and a 32 MiB temporary filesystem. Files in `/tmp` survive shell calls within that review and disappear when the container ends. Use `--scratch command` to reset temporary files on every shell call. The answer key, developer checkout, home directory, real cloud configuration and model credentials stay outside. The image is identified by immutable local ID before trials start. To compare against a stronger existing workflow, use `--image` with a pinned local Python image containing the owner's usual offline analysis tools. Both arms then receive those tools.

## Cases and scores

| Case | Owner decision |
|---|---|
| first-review | Separate approved public reach from a broad runtime role. |
| audience, denied, quiet | Compare two snapshots. Notice a wider audience, a denied read or an unchanged week. |
| repo, repo-quiet | Match exact locked versions and KEV. Respect the fixed-version boundary. |
| client | Reconcile session, shipped bundle and API evidence, including benign lookalikes. |
| access, watch | Check tenant test observations and scheduled collection intervals with retries. |
| rollout | Find the flagged image still allocated ordinary traffic after a source fix. |
| repair | Submit the corrected repository policy. A separate evaluator exercises own- and cross-tenant behavior for every role and resource, including unrelated public access. |

The required decisions, actions, facts and raw sources earn a full pass. The scorer accepts equivalent in-scope service IDs, absolute paths under /case and simple fact labels such as `role:`. Extra citations must exist in the fixture. Invalid JSON shapes receive format-only feedback within the original turn budget. The agent receives no feedback about the answer key. The scorecard also records missed decisions, extraneous or duplicate alerts, unsupported actions or citations, and false claims of complete coverage on incomplete tasks. Missing evidence or an invalid answer cannot earn a pass. The primary rubric requires a structured answer. Inspect individual trials for legitimate interpretations that the rubric missed.

The two arms share model ID, sampling settings, maximum completion tokens per turn, turn count, shell output cap and elapsed-time budget. The evaluator alternates arm order across shuffled pairs and starts fresh conversations. A time or turn limit counts as a failed review. A provider or container infrastructure failure interrupts the run. Output records exact image and source fingerprints, actual answers, shell calls, duration, and token counts and billing when reported by the adapter. Unknown cost stays null.

Use `--repeats` for independent attempts at the same case and seed. Seeds vary details, so the headline paired difference and its descriptive bootstrap interval weight scenario families equally. A few synthetic families can only support a pilot claim. Track completion times and false assurances alongside the headline number. A quiet case can score correctly without demonstrating detection skill.

## Keep a blind evaluation

An independent reviewer can write a private pack of synthetic cases before seeing results. The pack is a JSON object with `format` equal to `oidome-synthetic-review-v1` and a `cases` object. Each case has a `prompt`, a `files` map from relative path to literal text, expected `coverage`, and `decisions` containing `kind`, `subject`, `action`, `sources` and `facts`. The pack is data. Only the files and prompt reach the agent. Keep the pack and trial-level answers outside the public repo while the cases are held back.

```sh
uv run python benchmarks/agent_review/bench.py --model YOUR_MODEL \
  --adapter benchmarks/agent_review/local_model.py --out /tmp/oidome-blind \
  --holdout /path/to/private-synthetic-pack.json --seeds 1 --repeats 3
```

For a shareable result use `scorecard.py RUN --share NEW_DIRECTORY`. It includes scores, budgets and evidence fingerprints while keeping raw answers, shell commands, holdout filenames and local paths private.

To track releases, run both arms again. Use `scorecard.py NEW --previous OLD` to compare common tasks with the same model, environment, budgets, protocol, evidence and grading key. A model upgrade needs a fresh baseline. A human pilot should separately measure time saved and whether the owner actually acted on the advice.

## Audit decision quality

The structured score remains the primary metric. For a separate review of semantic correctness, run `adjudicate.py prepare RUN --out PRIVATE_DIRECTORY` with the checkout and original raw trials used for that run. Add `--holdout PACK` for private tasks. Only `sheet.json` goes to two independent adjudicators. It contains the task, required decisions and submitted answer, with randomized IDs and no trial arm or command history. Keep the mapping and the sheet private for held-back cases.

Each adjudicator returns a JSON object mapping every sheet ID to `pass` or `fail`. Use `adjudicate.py score mapping.json first.json second.json`. Report consensus passes, disagreements and missing submissions per arm. A behavioral repair must still pass its executable checks. Preserve the original structured scores when an answer makes sense to a reader but misses the answer contract.

## Review a fix across builds

The `fix-clean`, `fix-regression`, and `fix-gap` cases compare two CI builds. They distinguish a closed access failure, a newly broken legitimate operation and a missing guard. `fix-rollout` adds a serving revision with an affected image. `repair` independently exercises a submitted policy against held-back user behavior.

For a signed-in Claude Code installation, pass `--adapter benchmarks/agent_review/claude_cli.py` and its model ID. The adapter runs in a fresh temporary directory with model tools and MCP disabled. Only the benchmark executes shell requests. Claude CLI controls its own sampling and output-token limits. Compare its arms using the same CLI version and settings.

The harder `repair-shared` task couples a private route to a public catalog through a shared grant. Its behavioral verifier checks legitimate catalog access even though the CI sample covers only the private route. To evaluate a proposed release on a frozen model panel, use `climb.py --incumbent OLD_MINI OLD_CLAUDE --candidate NEW_MINI NEW_CLAUDE`. Promotion requires an increase in strict passes and in the paired gain with zero lost correct repairs or new false assurances. The [repair hill-climb protocol](results/fix-hillclimb/protocol.md) fixes the cases, holdout and stopping rule.

Use `--product-ref COMMIT` to run the current evaluator against an earlier local Git revision. The evaluator takes the package and skills from that commit and records the resolved commit and file hashes. The case generators, image, settings and grading stay under the evaluator checkout. This lets the same new task compare two package versions.
