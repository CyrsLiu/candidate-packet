from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from filer.config import FilerConfig, load_shared_secret
from filer.pipeline import FilerPipeline


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run all Crescent Harbor manifest scenarios end-to-end."
    )
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        default=Path("scenarios"),
        help="Directory containing scenario JSON files",
    )
    parser.add_argument(
        "--schema-path",
        type=Path,
        default=Path("schema/manifest.schema.json"),
        help="Path to manifest JSON Schema",
    )
    parser.add_argument(
        "--rules-path",
        type=Path,
        default=Path("rules/rules.json"),
        help="Path to machine-readable rules file",
    )
    parser.add_argument(
        "--secrets-path",
        type=Path,
        default=Path("mock-customs/secrets.json"),
        help="Path to mock customs secrets file",
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:8080",
        help="Mock customs base URL",
    )
    parser.add_argument(
        "--filer-id",
        default="CHC100001",
        help="Direct filer ID",
    )
    parser.add_argument(
        "--legal-name",
        default="Crescent Harbor Filing Solutions LLC",
        help="Filer legal name to include in manifests",
    )
    parser.add_argument(
        "--contact-email",
        default="ops@ch-filing.example",
        help="Filer contact email to include in manifests",
    )
    parser.add_argument(
        "--signer-name",
        default="Alex Mercer",
        help="Name for filerSignature.signerName",
    )
    parser.add_argument(
        "--signer-title",
        default="Director of Customs Compliance",
        help="Title for filerSignature.signerTitle",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results.json"),
        help="Path to output results report",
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
    results = pipeline.run_all_scenarios(args.scenarios_dir)

    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")

    outcomes = [entry["outcome"] for entry in results.get("results", [])]
    counts = Counter(outcomes)
    print(json.dumps({"resultsFile": str(args.output), "summary": counts}, default=dict))

    return 1 if counts.get("error", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
