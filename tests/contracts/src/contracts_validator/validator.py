"""Pure contract validators for JSON schemas, env templates, and Docker Compose."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator


def load_json_schema(path: Path) -> dict[str, Any]:
    """Load and verify that a JSON file is a valid Draft 2020-12 JSON Schema."""
    schema: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def validate_against_schema(payload: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Validate a dictionary against a JSON Schema with format checks and deterministic ordering."""
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda err: ([str(segment) for segment in err.path], err.message),
    )
    return [err.message for err in errors]


def load_env_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from a dotenv template, rejecting empty or duplicate keys."""
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Malformed env line without '=': {line}")
        key, value = line.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            raise ValueError(f"Empty env key in line: {line}")
        if clean_key in values:
            raise ValueError(f"Duplicate env key: {clean_key}")
        values[clean_key] = value.strip()
    return values


def validate_env_keys(env_map: dict[str, str], required_keys: set[str]) -> list[str]:
    """Return missing required environment variable names in sorted order."""
    return sorted(required_keys - set(env_map.keys()))


def load_yaml_file(path: Path) -> dict[str, Any]:
    """Load a YAML mapping from disk."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return data


def validate_compose_security_baseline(compose_data: dict[str, Any]) -> list[str]:
    """Ensure every Docker Compose service declares active healthcheck and no-new-privileges."""
    violations: list[str] = []
    services = compose_data.get("services")
    if not isinstance(services, dict) or not services:
        return ["docker-compose must define at least one service"]

    for service_name, config in services.items():
        if not isinstance(config, dict):
            violations.append(f"service '{service_name}' configuration must be a mapping")
            continue
        sec_opts = config.get("security_opt")
        if not isinstance(sec_opts, list) or "no-new-privileges:true" not in sec_opts:
            violations.append(
                f"service '{service_name}' missing security_opt 'no-new-privileges:true'"
            )
        healthcheck = config.get("healthcheck")
        if (
            not isinstance(healthcheck, dict)
            or not healthcheck.get("test")
            or healthcheck.get("disable", False)
        ):
            violations.append(f"service '{service_name}' missing active healthcheck")
    return violations
