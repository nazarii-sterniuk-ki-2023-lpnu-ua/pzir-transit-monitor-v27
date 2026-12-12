from __future__ import annotations

import threading

from server.api import run_http_server
from server.config import Settings
from server.processor import EventProcessor
from server.storage import Storage


def main() -> None:
    settings = Settings()
    if not settings.aio_username or not settings.aio_key:
        raise RuntimeError(
            "Заповніть AIO_USERNAME та AIO_KEY у файлі .env (скопіюйте з .env.example) перед запуском!"
        )

    storage = Storage(settings.db_path)
    processor = EventProcessor(settings=settings, storage=storage)
    processor.start()

    http_thread = threading.Thread(
        target=run_http_server,
        args=(settings, storage, processor),
        daemon=True,
    )
    http_thread.start()

    print(
        f"[START] Transit Monitor (Variant 27) | device={settings.device_id} | "
        f"MQTT={settings.mqtt_host}:{settings.mqtt_port} (TLS={settings.mqtt_use_tls}) | "
        f"Web UI: http://{settings.http_host}:{settings.http_port}"
    )

    try:
        while True:
            threading.Event().wait(1.0)
    except KeyboardInterrupt:
        print("\n[STOP] Shutting down...")
    finally:
        processor.stop()


if __name__ == "__main__":
    main()
