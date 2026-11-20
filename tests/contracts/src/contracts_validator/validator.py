"""Pure contract validators for JSON schemas, env templates, and Docker Compose."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker


def load_json_schema(path: Path) -> dict[str, Any]:
    """Load and verify that a JSON file is a valid Draft 2020-12 JSON Schema."""
    schema: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema


def validate_against_schema(payload: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    """Validate a dictionary against a JSON Schema and return sorted error messages."""
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.path))
    return [err.message for err in errors]


def load_env_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from a dotenv template, ignoring comments and blank lines."""
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Malformed env line without '=': {line}")
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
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
    """Ensure every Docker Compose service declares healthcheck and no-new-privileges."""
    violations: list[str] = []
    services = compose_data.get("services")
    if not isinstance(services, dict) or not services:
        return ["docker-compose must define at least one service"]

    for service_name, config in services.items():
        if not isinstance(config, dict):
            violations.append(f"service '{service_name}' configuration must be a mapping")
            continue
        sec_opts = config.get("security_opt", [])
        if "no-new-privileges:true" not in sec_opts:
            violations.append(
                f"service '{service_name}' missing security_opt 'no-new-privileges:true'"
            )
        if "healthcheck" not in config:
            violations.append(f"service '{service_name}' missing healthcheck")
    return violations
