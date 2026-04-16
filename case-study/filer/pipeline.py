from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .config import FilerConfig
from .customs_client import AuthorityAck, CustomsClient, CustomsClientError
from .manifest_builder import build_manifest
from .rules_engine import (
    ManifestHistoryRecord,
    RuleEvaluationContext,
    RulesEngine,
    record_accepted_manifest,
)
from .schema_validation import ManifestSchemaValidator


class FilerPipeline:
    def __init__(
        self,
        config: FilerConfig,
        schema_path: Path,
        rules_path: Path,
        base_url: str,
    ) -> None:
        self._config = config
        self._schema_validator = ManifestSchemaValidator(schema_path)
        self._rules_engine = RulesEngine(rules_path)
        self._customs_client = CustomsClient(
            base_url=base_url,
            filer_id=config.filer_id,
            shared_secret=config.shared_secret,
        )
        self._manifest_history: Dict[str, ManifestHistoryRecord] = {}

    def run_all_scenarios(self, scenarios_dir: Path) -> dict[str, Any]:
        scenario_files = sorted(
            path for path in scenarios_dir.glob("*.json") if not path.name.startswith("._")
        )

        results: list[dict[str, Any]] = []
        for scenario_file in scenario_files:
            results.append(self.run_scenario_file(scenario_file))

        return {"results": results}

    def run_scenario_file(self, scenario_path: Path) -> dict[str, Any]:
        scenario_name = scenario_path.stem

        try:
            with scenario_path.open("r", encoding="utf-8") as f:
                scenario_data = json.load(f)
        except Exception as exc:
            return {
                "scenario": scenario_name,
                "outcome": "error",
                "errors": [f"Failed to load scenario: {exc}"],
            }

        build_time = datetime.now(timezone.utc)
        try:
            manifest = build_manifest(scenario_data, self._config, now_utc=build_time)
        except Exception as exc:
            return {
                "scenario": scenario_name,
                "outcome": "error",
                "errors": [f"Failed to build manifest: {exc}"],
            }

        warnings_payload: list[dict[str, Any]] = []

        schema_errors = self._schema_validator.validate(manifest)
        if schema_errors:
            return {
                "scenario": scenario_name,
                "manifestId": manifest.get("manifestId"),
                "outcome": "rejected_by_schema",
                "schemaErrors": [asdict(error) for error in schema_errors],
            }

        rule_context = RuleEvaluationContext(
            now_utc=datetime.now(timezone.utc),
            manifest_history=self._manifest_history,
        )
        rule_rejections, rule_warnings = self._rules_engine.evaluate(manifest, rule_context)

        if rule_warnings:
            warnings_payload = [asdict(finding) for finding in rule_warnings]

        if rule_rejections:
            result: dict[str, Any] = {
                "scenario": scenario_name,
                "manifestId": manifest.get("manifestId"),
                "outcome": "rejected_by_rules",
                "ruleErrors": [asdict(finding) for finding in rule_rejections],
            }
            if warnings_payload:
                result["warnings"] = warnings_payload
            return result

        try:
            receipt = self._customs_client.submit_manifest(manifest)
            ack = self._customs_client.poll_ack(receipt.receipt_id)
        except CustomsClientError as exc:
            return {
                "scenario": scenario_name,
                "manifestId": manifest.get("manifestId"),
                "outcome": "error",
                "errors": [str(exc)],
            }
        except Exception as exc:
            return {
                "scenario": scenario_name,
                "manifestId": manifest.get("manifestId"),
                "outcome": "error",
                "errors": [f"Unexpected transmission error: {exc}"],
            }

        return self._build_authority_result(
            scenario_name=scenario_name,
            manifest=manifest,
            ack=ack,
            warnings_payload=warnings_payload,
        )

    def _build_authority_result(
        self,
        scenario_name: str,
        manifest: dict[str, Any],
        ack: AuthorityAck,
        warnings_payload: List[dict[str, Any]],
    ) -> dict[str, Any]:
        if ack.status == "ACCEPTED":
            record_accepted_manifest(self._manifest_history, manifest)
            result: dict[str, Any] = {
                "scenario": scenario_name,
                "manifestId": manifest.get("manifestId"),
                "receiptId": ack.receipt_id,
                "outcome": "accepted",
            }
            if warnings_payload:
                result["warnings"] = warnings_payload
            return result

        result = {
            "scenario": scenario_name,
            "manifestId": manifest.get("manifestId"),
            "receiptId": ack.receipt_id,
            "outcome": "rejected_by_authority",
            "authorityErrors": ack.errors,
        }
        if warnings_payload:
            result["warnings"] = warnings_payload
        return result
