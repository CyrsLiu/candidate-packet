from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List

from jsonschema import Draft202012Validator, FormatChecker


@dataclass(frozen=True)
class SchemaErrorDetail:
    field_path: str
    message: str


class ManifestSchemaValidator:
    def __init__(self, schema_path: Path) -> None:
        with schema_path.open("r", encoding="utf-8") as f:
            schema = json.load(f)

        self._validator = Draft202012Validator(schema, format_checker=FormatChecker())

    def validate(self, manifest: dict[str, Any]) -> List[SchemaErrorDetail]:
        errors: list[SchemaErrorDetail] = []

        for err in sorted(self._validator.iter_errors(manifest), key=lambda e: list(e.absolute_path)):
            path = "/" + "/".join(str(segment) for segment in err.absolute_path)
            if path == "/":
                path = "/"
            errors.append(SchemaErrorDetail(field_path=path, message=err.message))

        return errors
