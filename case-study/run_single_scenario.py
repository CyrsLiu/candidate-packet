from __future__ import annotations

import argparse
import json
from pathlib import Path

from filer.config import FilerConfig, load_shared_secret
from filer.pipeline import FilerPipeline


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a single Crescent Harbor scenario for debugging."
    )
    parser.add_argument(
        "scenario",
        type=Path,
        help="Path to one scenario JSON file",
    )
    parser.add_argument(
        "--schema-path",
        type=Path,
        default=Path("schema/manifest.schema.json"),
    )
    parser.add_argument(
        "--rules-path",
        type=Path,
        default=Path("rules/rules.json"),
    )
    parser.add_argument(
        "--secrets-path",
        type=Path,
        default=Path("mock-customs/secrets.json"),
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:8080",
    )
    parser.add_argument(
        "--filer-id",
        default="CHC100001",
    )
    parser.add_argument(
        "--legal-name",
        default="Crescent Harbor Filing Solutions LLC",
    )
    parser.add_argument(
        "--contact-email",
        default="ops@ch-filing.example",
    )
    parser.add_argument(
        "--signer-name",
        default="Alex Mercer",
    )
    parser.add_argument(
        "--signer-title",
        default="Director of Customs Compliance",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    shared_secret = load_shared_secret(args.secrets_path, args.filer_id)
    config = FilerConfig(
        filer_id=args.filer_id,
        legal_name=args.legal_name,
        contact_email=args.contact_email,
        signer_name=args.signer_name,
        signer_title=args.signer_title,
        shared_secret=shared_secret,
        base_url=args.base_url,
    )

    pipeline = FilerPipeline(
        config=config,
        schema_path=args.schema_path,
        rules_path=args.rules_path,
        base_url=args.base_url,
    )

    result = pipeline.run_scenario_file(args.scenario)
    print(json.dumps(result, indent=2))

    return 1 if result.get("outcome") == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
