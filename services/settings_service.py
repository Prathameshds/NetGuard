"""Effective application settings: defaults overridden by stored values, all validated."""
from __future__ import annotations

import config
from models import repository
from security import validators as v

_VALIDATORS = {
    "scan_timeout": v.validate_timeout,
    "max_ports_per_scan": v.validate_ports_limit,
    "max_workers": v.validate_workers,
    "history_max_scans": v.validate_history_limit,
    "grab_banners": lambda value: v.validate_bool(value, "Grab banners"),
    "report_title": v.validate_report_title,
}


def effective(db_path: str) -> dict:
    values = dict(config.DEFAULT_SETTINGS)
    for key, stored in repository.get_setting_overrides(db_path).items():
        if key in _VALIDATORS:
            try:
                values[key] = _VALIDATORS[key](stored)
            except v.ValidationError:
                # A corrupted stored value must not weaken limits: fall back to the default.
                values[key] = config.DEFAULT_SETTINGS[key]
    return values


def update(db_path: str, payload: object) -> dict:
    if not isinstance(payload, dict) or not payload:
        raise v.ValidationError("Send a JSON object with at least one setting.")
    unknown = sorted(set(payload) - set(_VALIDATORS))
    if unknown:
        raise v.ValidationError(f"Unknown setting: {unknown[0]}")
    cleaned = {key: _VALIDATORS[key](value) for key, value in payload.items()}
    repository.save_settings(db_path, cleaned)
    return effective(db_path)
