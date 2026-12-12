from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

ALLOWED_SOURCES = {"simulated", "modeled_adc", "sensor"}
ALLOWED_ACK_STATUSES = {"applied", "expired"}
MIN_TEMP_C = -55.0
MAX_TEMP_C = 125.0

UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


class ContractValidationError(ValueError):
    """Помилка валідації JSON-контракту або MQTT-топіка."""


def parse_utc_iso(ts_str: str) -> datetime:
    if not isinstance(ts_str, str) or not ts_str.endswith("Z"):
        raise ContractValidationError("Часова мітка має бути рядком UTC у форматі ISO-8601 із суфіксом Z")
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError as exc:
        raise ContractValidationError(f"Некоректний формат часу UTC: {ts_str}") from exc


def validate_adafruit_topic(
    topic: str,
    expected_feed_key: str,
    expected_topic: str | None = None,
) -> None:
    if not isinstance(topic, str) or not topic:
        raise ContractValidationError("Порожній MQTT-топік")
    if expected_topic is not None and topic != expected_topic:
        raise ContractValidationError(
            f"Невідповідність MQTT-топіка: отримано '{topic}', очікувалося '{expected_topic}'"
        )
    parts = topic.split("/")
    if len(parts) != 3 or not parts[0] or parts[1] != "feeds" or parts[2] != expected_feed_key:
        raise ContractValidationError(
            f"Топік '{topic}' не відповідає шаблону Adafruit IO '<username>/feeds/{expected_feed_key}'"
        )


def validate_telemetry(
    payload: dict[str, Any],
    topic: str,
    expected_device_id: str = "transit-27",
    expected_topic: str | None = None,
    now_utc: datetime | None = None,
    max_age_s: float = 120.0,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ContractValidationError("Payload має бути JSON-об'єктом")

    validate_adafruit_topic(
        topic=topic,
        expected_feed_key="transit-telemetry",
        expected_topic=expected_topic,
    )

    required = (
        "schema_version",
        "event_id",
        "device_id",
        "observed_at",
        "metric",
        "value",
        "unit",
        "source",
    )
    for field in required:
        if field not in payload:
            raise ContractValidationError(f"Відсутнє обов'язкове поле: {field}")

    if payload["schema_version"] != 1 or isinstance(payload["schema_version"], bool):
        raise ContractValidationError(f"Непідтримувана версія схеми: {payload['schema_version']}")

    event_id = payload["event_id"]
    if not isinstance(event_id, str) or not UUID_V4_RE.fullmatch(event_id):
        raise ContractValidationError(f"Поле event_id має бути валідним UUID v4 (RFC 4122): {event_id!r}")

    device_id = payload["device_id"]
    if not isinstance(device_id, str) or device_id != expected_device_id:
        raise ContractValidationError(
            f"Неочікуваний device_id: отримано '{device_id}', очікувалося '{expected_device_id}'"
        )

    observed_dt = parse_utc_iso(payload["observed_at"])
    ref_now = now_utc or datetime.now(timezone.utc)
    age_s = (ref_now - observed_dt).total_seconds()
    if age_s > max_age_s:
        raise ContractValidationError(f"Застаріла подія: вік {age_s:.1f} с > {max_age_s} с")
    if age_s < -30.0:
        raise ContractValidationError("Подія з майбутнього (розсинхронізація годинника)")

    if payload["metric"] != "temperature" or payload["unit"] != "C":
        raise ContractValidationError("Некоректна метрика або одиниця вимірювання")

    value = payload["value"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ContractValidationError("Поле value має бути числом")

    val_float = float(value)
    if not (MIN_TEMP_C <= val_float <= MAX_TEMP_C):
        raise ContractValidationError(f"Значення {val_float} °C виходить за межі датчика DS18B20")

    source = payload["source"]
    if source not in ALLOWED_SOURCES:
        raise ContractValidationError(f"Неприпустимий тип джерела: {source}")

    led_state: bool | None = None
    if "led_state" in payload and payload["led_state"] is not None:
        if not isinstance(payload["led_state"], bool):
            raise ContractValidationError("Поле led_state у телеметрії має бути булевим (true/false)")
        led_state = payload["led_state"]

    return {
        "schema_version": 1,
        "event_id": event_id.lower(),
        "device_id": device_id,
        "observed_at": payload["observed_at"],
        "observed_dt": observed_dt,
        "metric": "temperature",
        "value": round(val_float, 3),
        "unit": "C",
        "source": source,
        "led_state": led_state,
    }


def validate_ack(
    payload: dict[str, Any],
    topic: str,
    expected_device_id: str = "transit-27",
    expected_topic: str | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ContractValidationError("ACK payload має бути JSON-об'єктом")

    validate_adafruit_topic(
        topic=topic,
        expected_feed_key="transit-ack",
        expected_topic=expected_topic,
    )

    for field in ("command_id", "device_id", "status", "led_state", "ack_at"):
        if field not in payload:
            raise ContractValidationError(f"У повідомленні ACK відсутнє обов'язкове поле: {field}")

    command_id = payload["command_id"]
    if not isinstance(command_id, str) or not (4 <= len(command_id) <= 64):
        raise ContractValidationError("Некоректний command_id у ACK")

    device_id = payload["device_id"]
    if not isinstance(device_id, str) or device_id != expected_device_id:
        raise ContractValidationError(f"Неочікуваний device_id у ACK: {device_id}")

    status = payload["status"]
    if not isinstance(status, str) or status not in ALLOWED_ACK_STATUSES:
        raise ContractValidationError(f"Неприпустимий статус ACK: {status}")

    led_state = payload["led_state"]
    if not isinstance(led_state, bool):
        raise ContractValidationError("Поле led_state у ACK має бути булевим (true/false)")

    ack_dt = parse_utc_iso(payload["ack_at"])

    return {
        "command_id": command_id,
        "device_id": device_id,
        "status": status,
        "led_state": led_state,
        "ack_at": payload["ack_at"],
        "ack_dt": ack_dt,
    }
