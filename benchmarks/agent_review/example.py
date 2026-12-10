"""Export a public synthetic scenario for a manual review with an existing agent."""

import argparse
import tempfile
from pathlib import Path

from cases import CASES, build


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--seed", type=int, default=73)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        case = build(args.case, args.seed, Path(tmp), args.out)
    print(case.prompt)


if __name__ == "__main__":
    main()
