# ПЗІР Варіант 27 — Транзитний моніторинг температури рефрижератора (Етап 1)

## Структура проєкту
- `firmware/` — прошивка вузла ESP32 + DS18B20 для Wokwi (`sketch.ino`, `diagram.json`, `libraries.txt`):
  - підключення до `io.adafruit.com:8883` через TLS (`WiFiClientSecure` + кореневі сертифікати CA);
  - генерація UUID v4 (`esp_random()`), перевірка `device_id`, `issued_at`, `expires_at` у `mqttCallback()`;
  - збереження стану тривоги та 16 останніх `command_id` у NVS (`Preferences`);
  - неблокуюча машина станів із кільцевим офлайн-буфером на 32 вимірювання та відправкою `led_state` у ACK.
- `server/` — серверна логіка обробки подій, політики та REST API:
  - `config.py` — конфігурація з підтримкою `.env` і TLS (`8883`);
  - `contract.py` — уніфікована валідація топіків `<username>/feeds/<feed_key>`, RFC 4122 UUID v4, діапазону DS18B20 та `led_state` у телеметрії й ACK;
  - `policy.py` — накопичення порушення `> 8.0 °C` (300 с), обмеження розриву `dt_max = 30 с`, гістерезис `< 7.0 °C` (2 вимірювання);
  - `storage.py` — SQLite (WAL), дедуплікація за `event_id`, аудит команд із TTL (`sent` -> `applied` / `unknown`);
  - `processor.py` — MQTT-клієнт, розпакування обгортки Adafruit IO `{"value": "..."}`, звірка `led_state` та автокорекція стану після перезавантаження ESP32;
  - `api.py` — веб-інтерфейс та REST API (`/health`, `/api/devices/transit-27/state`, `/latest`, `/events`, `/commands`).
- `tests/test_policy.py` — автоматизовані модульні та інтеграційні тести `T1–T10`.

## Запуск тестів (T1–T10)
```powershell
python -m unittest discover -s tests -v
```

## Запуск сервера
1. Скопіюйте `.env.example` у `.env` і вкажіть свій `AIO_KEY`.
2. Встановіть залежність: `pip install -r requirements.txt`
3. Запустіть сервіс: `python main.py`
