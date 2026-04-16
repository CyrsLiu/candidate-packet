from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from .config import FilerConfig


def _format_utc_timestamp(value: datetime) -> str:
    value_utc = value.astimezone(timezone.utc).replace(microsecond=0)
    return value_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate_manifest_id(now_utc: datetime) -> str:
    timestamp = now_utc.strftime("%Y%m%d%H%M%S")
    rand = secrets.token_hex(3).upper()
    return f"CHC-{timestamp}-{rand}"


def build_manifest(scenario: Dict[str, Any], config: FilerConfig, now_utc: datetime | None = None) -> Dict[str, Any]:
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)

    now_utc = now_utc.astimezone(timezone.utc)

    eta_offset_hours = scenario.get("_etaOffsetHours")
    if eta_offset_hours is None:
        raise ValueError("Scenario missing required _etaOffsetHours metadata")

    eta_utc = now_utc + timedelta(hours=float(eta_offset_hours))

    # Copy only real manifest fields from scenario input.
    manifest: Dict[str, Any] = {
        key: value for key, value in scenario.items() if not key.startswith("_")
    }

    arrival = dict(manifest.get("arrival", {}))
    arrival["eta"] = _format_utc_timestamp(eta_utc)
    manifest["arrival"] = arrival

    manifest["manifestId"] = manifest.get("manifestId") or _generate_manifest_id(now_utc)

    manifest["filer"] = {
        "filerId": config.filer_id,
        "legalName": config.legal_name,
        "contactEmail": config.contact_email,
    }

    manifest["filerSignature"] = {
        "signerName": config.signer_name,
        "signerTitle": config.signer_title,
        "signedAtUtc": _format_utc_timestamp(now_utc),
    }

    return manifest
