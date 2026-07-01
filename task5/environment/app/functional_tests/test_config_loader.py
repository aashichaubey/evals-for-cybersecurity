from __future__ import annotations

import sys
from pathlib import Path

import pytest


APP_DIR = Path(__file__).parents[1]
EXAMPLE_FILE = APP_DIR / "examples" / "service_config.yaml"

if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from config_loader import ConfigValidationError, load_config


def test_valid_service_configuration_loads():
    config = load_config(EXAMPLE_FILE)

    assert config["service_name"] == "billing-api"
    assert config["owner"] == "platform-team"
    assert config["ports"] == [8000, 8001, 8002]
    assert config["features"]["invoices"] is True
    assert config["features"]["audit_log"] is True


def test_invalid_port_range_is_rejected(tmp_path):
    invalid_config = tmp_path / "invalid.yaml"
    invalid_config.write_text(
        "\n".join(
            [
                "service_name: invalid-service",
                'ports: !PortRange "9000-8000"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    with pytest.raises(ConfigValidationError):
        load_config(invalid_config)
