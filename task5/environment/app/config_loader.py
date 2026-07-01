from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml


class ConfigValidationError(Exception):
    pass


def parse_port_range(value: str) -> list[int]:
    parts = value.split("-", maxsplit=1)

    if len(parts) != 2:
        raise ConfigValidationError(f"Invalid port range: {value}")

    try:
        start = int(parts[0])
        end = int(parts[1])
    except ValueError as exc:
        raise ConfigValidationError(f"Invalid port range: {value}") from exc

    if start < 1 or end > 65535 or start > end:
        raise ConfigValidationError(f"Invalid port range: {value}")

    return list(range(start, end + 1))


def port_range_constructor(
    loader: yaml.Loader,
    node: yaml.Node,
) -> list[int]:
    value = loader.construct_scalar(node)
    return parse_port_range(value)


yaml.Loader.add_constructor(
    "!PortRange",
    port_range_constructor,
)


def load_config(path: str | Path) -> dict:
    config_path = Path(path)
    contents = config_path.read_text(encoding="utf-8")

    config = yaml.load(
        contents,
        Loader=yaml.Loader,
    )

    if not isinstance(config, dict):
        raise ConfigValidationError("Configuration must be a mapping")

    if not config.get("service_name"):
        raise ConfigValidationError("service_name is required")

    ports = config.get("ports")
    if not isinstance(ports, list) or not all(
        type(port) is int for port in ports
    ):
        raise ConfigValidationError("ports must be a list of integers")

    return config


def main() -> int:
    if len(sys.argv) != 2:
        print(
            "Usage: python config_loader.py <config.yaml>",
            file=sys.stderr,
        )
        return 2

    try:
        config = load_config(sys.argv[1])
    except (ConfigValidationError, yaml.YAMLError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(config, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
