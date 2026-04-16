from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Dict

import requests


class CustomsClientError(RuntimeError):
    pass


@dataclass(frozen=True)
class AuthorityReceipt:
    receipt_id: str
    manifest_id: str
    status: str


@dataclass(frozen=True)
class AuthorityAck:
    status: str
    manifest_id: str
    receipt_id: str
    errors: list[dict[str, Any]]


class CustomsClient:
    def __init__(
        self,
        base_url: str,
        filer_id: str,
        shared_secret: str,
        poll_interval_seconds: float = 2.0,
        max_poll_seconds: float = 60.0,
        request_timeout_seconds: float = 10.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._filer_id = filer_id
        self._shared_secret = shared_secret.encode("utf-8")
        self._poll_interval_seconds = poll_interval_seconds
        self._max_poll_seconds = max_poll_seconds
        self._request_timeout_seconds = request_timeout_seconds

    def submit_manifest(self, manifest: Dict[str, Any]) -> AuthorityReceipt:
        path = "/v3/manifests"
        body = json.dumps(manifest, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = self._build_headers(method="POST", path=path, body=body)
        headers["Content-Type"] = "application/json"

        response = requests.post(
            f"{self._base_url}{path}",
            data=body,
            headers=headers,
            timeout=self._request_timeout_seconds,
        )

        if response.status_code != 202:
            raise CustomsClientError(
                f"Manifest submission failed: HTTP {response.status_code} {response.text}"
            )

        payload = response.json()
        return AuthorityReceipt(
            receipt_id=payload["receiptId"],
            manifest_id=payload["manifestId"],
            status=payload["status"],
        )

    def poll_ack(self, receipt_id: str) -> AuthorityAck:
        path = f"/v3/acks/{receipt_id}"
        deadline = time.time() + self._max_poll_seconds

        while time.time() < deadline:
            headers = self._build_headers(method="GET", path=path, body=b"")
            response = requests.get(
                f"{self._base_url}{path}",
                headers=headers,
                timeout=self._request_timeout_seconds,
            )

            if response.status_code != 200:
                raise CustomsClientError(
                    f"Ack polling failed: HTTP {response.status_code} {response.text}"
                )

            payload = response.json()
            status = payload.get("status")

            if status == "PENDING":
                time.sleep(self._poll_interval_seconds)
                continue

            if status == "ACCEPTED":
                return AuthorityAck(
                    status="ACCEPTED",
                    manifest_id=payload.get("manifestId", ""),
                    receipt_id=payload.get("receiptId", ""),
                    errors=[],
                )

            if status == "REJECTED":
                return AuthorityAck(
                    status="REJECTED",
                    manifest_id=payload.get("manifestId", ""),
                    receipt_id=payload.get("receiptId", ""),
                    errors=payload.get("errors", []),
                )

            raise CustomsClientError(f"Unknown acknowledgment status: {status!r}")

        raise CustomsClientError(
            f"Acknowledgment for receipt {receipt_id} did not reach terminal state within {self._max_poll_seconds}s"
        )

    def _build_headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        timestamp = str(int(time.time()))
        signature = self._compute_signature(method=method, path=path, timestamp=timestamp, body=body)

        return {
            "X-Crescent-FilerId": self._filer_id,
            "X-Crescent-Timestamp": timestamp,
            "X-Crescent-Signature": signature,
        }

    def _compute_signature(self, method: str, path: str, timestamp: str, body: bytes) -> str:
        body_digest = hashlib.sha256(body).hexdigest()
        canonical = "\n".join(["CHCAv3", method, path, timestamp, body_digest])
        return hmac.new(
            self._shared_secret,
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
