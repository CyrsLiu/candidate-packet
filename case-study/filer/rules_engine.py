from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple


@dataclass(frozen=True)
class RuleFinding:
    rule_id: str
    severity: str
    field_path: str
    message: str
    spec_ref: str
    rejection_code: Optional[str] = None


@dataclass
class ManifestHistoryRecord:
    original_imo_number: str
    original_eta: str
    last_amendment_sequence: Optional[int] = None


@dataclass
class RuleEvaluationContext:
    now_utc: datetime
    manifest_history: Dict[str, ManifestHistoryRecord]


def record_accepted_manifest(
    manifest_history: Dict[str, ManifestHistoryRecord], manifest: Dict[str, Any]
) -> None:
    manifest_id = manifest.get("manifestId")
    if not isinstance(manifest_id, str):
        return

    vessel = manifest.get("vessel", {})
    arrival = manifest.get("arrival", {})
    amendment_sequence = manifest.get("amendmentSequence")

    existing = manifest_history.get(manifest_id)

    if amendment_sequence is None:
        manifest_history[manifest_id] = ManifestHistoryRecord(
            original_imo_number=str(vessel.get("imoNumber", "")),
            original_eta=str(arrival.get("eta", "")),
            last_amendment_sequence=None,
        )
        return

    amendment_sequence_int = int(amendment_sequence)

    if existing is None:
        manifest_history[manifest_id] = ManifestHistoryRecord(
            original_imo_number=str(vessel.get("imoNumber", "")),
            original_eta=str(arrival.get("eta", "")),
            last_amendment_sequence=amendment_sequence_int,
        )
        return

    existing.last_amendment_sequence = amendment_sequence_int


class RulesEngine:
    _TERMINAL_BY_VESSEL_TYPE = {
        "CONTAINER": {"CH-A", "CH-B"},
        "BULK": {"CH-C"},
        "TANKER": {"CH-C"},
        "RORO": {"CH-D"},
        "GENERAL": {"CH-A", "CH-B", "CH-C", "CH-D"},
    }

    _EMAIL_PATTERN = re.compile(
        r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
    )

    def __init__(self, rules_path: Path) -> None:
        with rules_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        self._rules: list[dict[str, Any]] = data["rules"]
        self._custom_checks: Dict[
            str, Callable[[dict[str, Any], dict[str, Any], RuleEvaluationContext], list[tuple[str, str]]]
        ] = {
            "rfc5322EmailAddrSpec": self._check_email_syntax,
            "imoCheckDigit": self._check_imo_check_digit,
            "vesselTypeTerminalConsistent": self._check_vessel_terminal_consistency,
            "containerIdUniqueness": self._check_container_id_uniqueness,
            "ballastExclusivity": self._check_ballast_exclusivity,
            "vinListMatchesQuantity": self._check_vin_list_matches_quantity,
            "class7RequiresPriorAuth": self._check_class7_prior_auth,
            "hazmatProportionUnderQuarter": self._check_hazmat_proportion,
            "hazmatPresenceWarning": self._check_hazmat_presence_warning,
            "declaredValueTotalMatchesSum": self._check_declared_value_total,
            "twoDecimalPlacePrecision": self._check_container_precision,
            "exactlyOneMaster": self._check_exactly_one_master,
            "crewAgeRange": self._check_crew_age_range,
            "masterHasNationality": self._check_master_nationality,
            "filingNotTooEarly": self._check_not_too_early,
            "filingNotTooLate": self._check_not_too_late,
            "amendmentInvariants": self._check_amendment_invariants,
            "amendmentSequenceMonotonic": self._check_amendment_sequence_monotonic,
        }

    def evaluate(
        self, manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> tuple[list[RuleFinding], list[RuleFinding]]:
        rejections: list[RuleFinding] = []
        warnings: list[RuleFinding] = []

        for rule in self._rules:
            findings = self._evaluate_rule(rule, manifest, context)
            if rule["severity"] == "reject":
                rejections.extend(findings)
            else:
                warnings.extend(findings)

        return rejections, warnings

    def _evaluate_rule(
        self,
        rule: dict[str, Any],
        manifest: dict[str, Any],
        context: RuleEvaluationContext,
    ) -> list[RuleFinding]:
        check = rule["check"]
        check_type = check["type"]

        if check_type == "custom":
            check_name = check["name"]
            handler = self._custom_checks.get(check_name)
            if handler is None:
                raise ValueError(f"No custom handler registered for {check_name}")
            raw_findings = handler(rule, manifest, context)
        elif check_type == "regex":
            raw_findings = self._check_regex(rule, manifest)
        elif check_type == "minValue":
            raw_findings = self._check_min_value(rule, manifest)
        elif check_type == "maxValue":
            raw_findings = self._check_max_value(rule, manifest)
        elif check_type == "minItems":
            raw_findings = self._check_min_items(rule, manifest)
        elif check_type == "notEquals":
            raw_findings = self._check_not_equals(rule, manifest)
        else:
            raise ValueError(f"Unsupported rule check type: {check_type}")

        return [
            RuleFinding(
                rule_id=rule["id"],
                severity=rule["severity"],
                field_path=path,
                message=message,
                spec_ref=rule.get("specRef", ""),
                rejection_code=rule.get("rejectionCode"),
            )
            for path, message in raw_findings
        ]

    def _check_regex(self, rule: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
        pattern = re.compile(rule["check"]["pattern"])
        findings: list[tuple[str, str]] = []

        for path, value in self._resolve_pointer(manifest, rule["field"]):
            if not isinstance(value, str) or pattern.fullmatch(value) is None:
                findings.append(
                    (
                        path,
                        f"Value must match pattern {pattern.pattern}; got {value!r}",
                    )
                )

        return findings

    def _check_min_value(self, rule: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
        minimum = rule["check"]["value"]
        findings: list[tuple[str, str]] = []

        for path, value in self._resolve_pointer(manifest, rule["field"]):
            if not isinstance(value, (int, float)) or value < minimum:
                findings.append((path, f"Value must be >= {minimum}; got {value!r}"))

        return findings

    def _check_max_value(self, rule: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
        maximum = rule["check"]["value"]
        findings: list[tuple[str, str]] = []

        for path, value in self._resolve_pointer(manifest, rule["field"]):
            if not isinstance(value, (int, float)) or value > maximum:
                findings.append((path, f"Value must be <= {maximum}; got {value!r}"))

        return findings

    def _check_min_items(self, rule: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
        minimum = rule["check"]["value"]
        findings: list[tuple[str, str]] = []

        for path, value in self._resolve_pointer(manifest, rule["field"]):
            size = len(value) if isinstance(value, list) else -1
            if size < minimum:
                findings.append((path, f"Array must contain at least {minimum} item(s); got {size}"))

        return findings

    def _check_not_equals(self, rule: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
        disallowed = rule["check"]["value"]
        findings: list[tuple[str, str]] = []

        for path, value in self._resolve_pointer(manifest, rule["field"]):
            if value == disallowed:
                findings.append((path, f"Value {disallowed!r} is reserved and not permitted"))

        return findings

    def _check_email_syntax(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del context
        email = manifest.get("filer", {}).get("contactEmail")
        if isinstance(email, str) and self._EMAIL_PATTERN.fullmatch(email):
            return []
        return [(rule["field"], f"Invalid contact email format: {email!r}")]

    def _check_imo_check_digit(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del context
        imo_number = manifest.get("vessel", {}).get("imoNumber")
        if not isinstance(imo_number, str):
            return [(rule["field"], "IMO number is missing")]

        match = re.fullmatch(r"IMO(\d{7})", imo_number)
        if match is None:
            return [(rule["field"], f"IMO number must match IMO followed by 7 digits; got {imo_number!r}")]

        digits = match.group(1)
        total = sum(int(digit) * weight for digit, weight in zip(digits[:6], [7, 6, 5, 4, 3, 2]))
        expected = total % 10
        actual = int(digits[6])
        if expected != actual:
            return [(rule["field"], f"Invalid IMO check digit: expected {expected}, got {actual}")]

        return []

    def _check_vessel_terminal_consistency(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del context
        vessel_type = manifest.get("vessel", {}).get("vesselType")
        terminal = manifest.get("arrival", {}).get("terminal")
        allowed_terminals = self._TERMINAL_BY_VESSEL_TYPE.get(vessel_type)

        if allowed_terminals is None:
            return [("/vessel/vesselType", f"Unsupported vesselType {vessel_type!r}")]

        if terminal not in allowed_terminals:
            allowed = ", ".join(sorted(allowed_terminals))
            return [
                (
                    rule["field"],
                    f"vesselType {vessel_type!r} is not permitted at terminal {terminal!r}; allowed terminals: {allowed}",
                )
            ]

        return []

    def _check_container_id_uniqueness(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        containers = manifest.get("containers", [])
        findings: list[tuple[str, str]] = []
        first_seen: dict[str, int] = {}

        for index, container in enumerate(containers):
            container_id = container.get("containerId")
            if not isinstance(container_id, str):
                continue

            if container_id in first_seen:
                findings.append(
                    (
                        f"/containers/{index}/containerId",
                        f"Duplicate containerId {container_id!r}; first seen at index {first_seen[container_id]}",
                    )
                )
            else:
                first_seen[container_id] = index

        return findings

    def _check_ballast_exclusivity(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        containers = manifest.get("containers", [])
        ballast_count = sum(1 for c in containers if c.get("type") == "BALLAST")

        if ballast_count == 0:
            return []

        if len(containers) != 1:
            return [("/containers", "BALLAST container must be the only container in the manifest")]

        return []

    def _check_vin_list_matches_quantity(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []

        for index, container in enumerate(manifest.get("containers", [])):
            if container.get("type") != "VEH":
                continue

            vins = container.get("vins")
            quantity = container.get("quantity")
            if not isinstance(vins, list) or not isinstance(quantity, int):
                findings.append((f"/containers/{index}/vins", "VEH container must include vins array and integer quantity"))
                continue

            if len(vins) != quantity:
                findings.append(
                    (
                        f"/containers/{index}/vins",
                        f"VEH vins length must equal quantity ({quantity}); got {len(vins)}",
                    )
                )

        return findings

    def _check_class7_prior_auth(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []

        for index, container in enumerate(manifest.get("containers", [])):
            if container.get("type") == "HAZ" and container.get("hazardClass") == "7":
                prior_auth = container.get("priorAuthorizationRef")
                if not isinstance(prior_auth, str) or not prior_auth.strip():
                    findings.append(
                        (
                            f"/containers/{index}/priorAuthorizationRef",
                            "Class 7 hazmat requires priorAuthorizationRef",
                        )
                    )

        return findings

    def _check_hazmat_proportion(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []
        haz_containers: list[tuple[int, dict[str, Any]]] = [
            (index, container)
            for index, container in enumerate(manifest.get("containers", []))
            if container.get("type") == "HAZ"
        ]

        if not haz_containers:
            return []

        total_haz_weight_kg = Decimal("0")
        for index, container in haz_containers:
            gross_weight = container.get("grossWeightKg")
            if gross_weight is None:
                findings.append(
                    (
                        f"/containers/{index}/grossWeightKg",
                        "HAZ container must include grossWeightKg so hazmat proportion can be enforced",
                    )
                )
                continue
            if not isinstance(gross_weight, (int, float)):
                findings.append((f"/containers/{index}/grossWeightKg", f"grossWeightKg must be numeric; got {gross_weight!r}"))
                continue

            total_haz_weight_kg += Decimal(str(gross_weight))

        if findings:
            return findings

        vessel_grt = manifest.get("vessel", {}).get("grossRegisterTons")
        if not isinstance(vessel_grt, (int, float)):
            return [("/vessel/grossRegisterTons", "grossRegisterTons must be numeric")]

        limit = Decimal(str(vessel_grt)) * Decimal("0.25")
        # grossWeightKg is provided in kilograms; convert to metric tons before
        # comparing against grossRegisterTons-derived threshold.
        total_haz_weight_tons = total_haz_weight_kg / Decimal("1000")
        if total_haz_weight_tons > limit:
            return [
                (
                    "/containers",
                    (
                        "Combined HAZ weight "
                        f"{total_haz_weight_tons}t exceeds 25% of vessel grossRegisterTons ({limit}t)"
                    ),
                )
            ]

        return []

    def _check_hazmat_presence_warning(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        has_hazmat = any(container.get("type") == "HAZ" for container in manifest.get("containers", []))
        if has_hazmat:
            return [("/containers", "Hazmat present: surface for harbormaster review")]
        return []

    def _check_declared_value_total(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        computed_total = Decimal("0")
        for container in manifest.get("containers", []):
            declared_value = Decimal(str(container.get("declaredValueUSD", 0)))
            rounded = declared_value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            computed_total += rounded

        declared_total = Decimal(str(manifest.get("declaredValueTotal", 0))).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )

        if declared_total != computed_total:
            return [
                (
                    "/declaredValueTotal",
                    f"declaredValueTotal must equal rounded sum of containers ({computed_total}); got {declared_total}",
                )
            ]

        return []

    def _check_container_precision(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []

        for index, container in enumerate(manifest.get("containers", [])):
            value = Decimal(str(container.get("declaredValueUSD", 0)))
            decimal_places = max(0, -value.as_tuple().exponent)
            if decimal_places > 2:
                findings.append(
                    (
                        f"/containers/{index}/declaredValueUSD",
                        f"declaredValueUSD has {decimal_places} decimal places and should be <= 2",
                    )
                )

        return findings

    def _check_exactly_one_master(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        crew = manifest.get("crew", [])
        master_count = sum(1 for member in crew if member.get("role") == "MASTER")
        if master_count != 1:
            return [("/crew", f"Expected exactly one MASTER crew member; found {master_count}")]
        return []

    def _check_crew_age_range(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []

        eta_value = manifest.get("arrival", {}).get("eta")
        if not isinstance(eta_value, str):
            return [("/arrival/eta", "arrival.eta is missing")]

        eta_date = self._parse_eta(eta_value).date()

        for index, member in enumerate(manifest.get("crew", [])):
            dob_str = member.get("dateOfBirth")
            if not isinstance(dob_str, str):
                findings.append((f"/crew/{index}/dateOfBirth", "dateOfBirth is missing"))
                continue

            dob = date.fromisoformat(dob_str)
            age = eta_date.year - dob.year - ((eta_date.month, eta_date.day) < (dob.month, dob.day))

            if age < 16 or age > 80:
                findings.append(
                    (
                        f"/crew/{index}/dateOfBirth",
                        f"Crew age at ETA must be between 16 and 80 inclusive; got {age}",
                    )
                )

        return findings

    def _check_master_nationality(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule, context
        findings: list[tuple[str, str]] = []

        for index, member in enumerate(manifest.get("crew", [])):
            if member.get("role") != "MASTER":
                continue

            nationality = member.get("nationality")
            if not isinstance(nationality, str) or not nationality.strip():
                findings.append((f"/crew/{index}/nationality", "MASTER nationality must be non-empty"))

        return findings

    def _check_not_too_early(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        eta = self._parse_eta(str(manifest.get("arrival", {}).get("eta")))
        delta_seconds = (eta - context.now_utc).total_seconds()
        if delta_seconds > 96 * 3600:
            return [(rule["field"], "Manifest is filed earlier than 96 hours prior to ETA")]
        return []

    def _check_not_too_late(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        eta = self._parse_eta(str(manifest.get("arrival", {}).get("eta")))
        delta_seconds = (eta - context.now_utc).total_seconds()
        if delta_seconds < 24 * 3600:
            return [(rule["field"], "Manifest is filed later than 24 hours prior to ETA")]
        return []

    def _check_amendment_invariants(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        amendment_sequence = manifest.get("amendmentSequence")
        if amendment_sequence is None:
            return []

        manifest_id = manifest.get("manifestId")
        if not isinstance(manifest_id, str):
            return [("/manifestId", "manifestId is required for amendment manifests")]

        history = context.manifest_history.get(manifest_id)
        if history is None:
            return [
                (
                    "/amendmentSequence",
                    "Amendment requires a previously accepted original manifest with the same manifestId",
                )
            ]

        findings: list[tuple[str, str]] = []

        current_imo = manifest.get("vessel", {}).get("imoNumber")
        if current_imo != history.original_imo_number:
            findings.append(("/vessel/imoNumber", "Amendment may not change vessel.imoNumber from original"))

        current_eta = manifest.get("arrival", {}).get("eta")
        if current_eta != history.original_eta:
            findings.append(("/arrival/eta", "Amendment may not change arrival.eta from original"))

        return findings

    def _check_amendment_sequence_monotonic(
        self, rule: dict[str, Any], manifest: dict[str, Any], context: RuleEvaluationContext
    ) -> list[tuple[str, str]]:
        del rule
        amendment_sequence = manifest.get("amendmentSequence")
        if amendment_sequence is None:
            return []

        try:
            sequence = int(amendment_sequence)
        except (TypeError, ValueError):
            return [("/amendmentSequence", f"amendmentSequence must be an integer; got {amendment_sequence!r}")]

        manifest_id = manifest.get("manifestId")
        if not isinstance(manifest_id, str):
            return [("/manifestId", "manifestId is required for amendment manifests")]

        history = context.manifest_history.get(manifest_id)

        if history is None or history.last_amendment_sequence is None:
            if sequence != 1:
                return [
                    (
                        "/amendmentSequence",
                        f"First amendment must have amendmentSequence=1; got {sequence}",
                    )
                ]
            return []

        expected = history.last_amendment_sequence + 1
        if sequence != expected:
            return [
                (
                    "/amendmentSequence",
                    f"amendmentSequence must increment by 1 from previous {history.last_amendment_sequence}; got {sequence}",
                )
            ]

        return []

    def _resolve_pointer(self, document: dict[str, Any], pointer: str) -> list[tuple[str, Any]]:
        if pointer == "/":
            return [("/", document)]

        parts = [part for part in pointer.split("/") if part]
        nodes: list[tuple[str, Any]] = [("", document)]

        for part in parts:
            next_nodes: list[tuple[str, Any]] = []
            for path, value in nodes:
                if part == "*":
                    if isinstance(value, list):
                        for index, item in enumerate(value):
                            next_nodes.append((f"{path}/{index}", item))
                    elif isinstance(value, dict):
                        for key, item in value.items():
                            next_nodes.append((f"{path}/{key}", item))
                    continue

                if isinstance(value, dict) and part in value:
                    next_nodes.append((f"{path}/{part}", value[part]))
                elif isinstance(value, list) and part.isdigit():
                    index = int(part)
                    if 0 <= index < len(value):
                        next_nodes.append((f"{path}/{index}", value[index]))

            nodes = next_nodes
            if not nodes:
                return []

        return [(path or "/", value) for path, value in nodes]

    @staticmethod
    def _parse_eta(eta_value: str) -> datetime:
        parsed = datetime.strptime(eta_value, "%Y-%m-%dT%H:%M:%SZ")
        return parsed.replace(tzinfo=timezone.utc)
