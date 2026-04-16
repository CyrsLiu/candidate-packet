from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FilerConfig:
    filer_id: str
    legal_name: str
    contact_email: str
    signer_name: str
    signer_title: str
    shared_secret: str
    base_url: str


def load_shared_secret(secrets_path: Path, filer_id: str) -> str:
    with secrets_path.open("r", encoding="utf-8") as f:
        secrets = json.load(f)

    if filer_id not in secrets:
        raise KeyError(f"No shared secret found for filerId {filer_id}")

    return secrets[filer_id]
