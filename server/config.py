from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(env_path: str = ".env") -> None:
    path = Path(env_path)
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


load_dotenv()


@dataclass(frozen=True)
class Settings:
    aio_username: str = os.getenv("AIO_USERNAME", "nazarii_pzir")
    aio_key: str = os.getenv("AIO_KEY", "")
    mqtt_host: str = os.getenv("MQTT_HOST", "io.adafruit.com")
    mqtt_port: int = int(os.getenv("MQTT_PORT", "8883"))
    mqtt_use_tls: bool = os.getenv("MQTT_USE_TLS", "true").lower() == "true"

    device_id: str = os.getenv("DEVICE_ID", "transit-27")
    threshold_c: float = float(os.getenv("THRESHOLD_C", "8.0"))
    hysteresis_c: float = float(os.getenv("HYSTERESIS_C", "7.0"))
    target_duration_s: float = float(os.getenv("TARGET_DURATION_S", "300.0"))
    max_sample_gap_s: float = float(os.getenv("MAX_SAMPLE_GAP_S", "30.0"))
    recovery_samples: int = int(os.getenv("RECOVERY_SAMPLES", "2"))
    cmd_ttl_s: int = int(os.getenv("CMD_TTL_S", "15"))
    max_event_age_s: float = float(os.getenv("MAX_EVENT_AGE_S", "120.0"))

    http_host: str = os.getenv("HOST", "127.0.0.1")
    http_port: int = int(os.getenv("PORT", "8000"))
    db_path: str = os.getenv("DB_PATH", "transit_v27.db")

    @property
    def topic_telemetry(self) -> str:
        return f"{self.aio_username}/feeds/transit-telemetry"

    @property
    def topic_command(self) -> str:
        return f"{self.aio_username}/feeds/transit-command"

    @property
    def topic_ack(self) -> str:
        return f"{self.aio_username}/feeds/transit-ack"

    @property
    def topic_chart(self) -> str:
        return f"{self.aio_username}/feeds/transit-chart"
