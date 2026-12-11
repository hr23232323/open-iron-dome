# Review dense request-log exports within the existing limits

> **Agent reference** for the dense-export memory check. [Developer guide](../../docs/guides/benchmarks.md#request-log-memory) · [Agent index](../../docs/agents/README.md)

Review the first 2,000 entries of a valid export and confirm that the rest of the JSON is well formed. Preserve verified evidence from valid files, including a burst in the first eight rows. A malformed file contributes zero rows or findings. Ordinary in-budget exports should give the same result as before.

CI runs the memory case on every pull request and push to main. It uses 50,000 small synthetic rows in less than 2 MiB. Its budget is 8 MiB of Python allocations during a CLI call, measured with tracemalloc after imports and fixture creation. It excludes interpreter startup and measures this input shape only.

From an OIDome checkout with its locked development environment installed, activate `.venv` so the factory's `python3` can find OIDome's package metadata. The evaluator imports the source from each candidate checkout. Pass this folder's `brief.md` and `contract.json` to a native project campaign. For a single check, run `.venv/bin/python benchmarks/request-log-memory/check.py dense`.
