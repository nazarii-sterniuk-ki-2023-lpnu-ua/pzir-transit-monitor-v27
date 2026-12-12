from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from server.config import Settings
from server.processor import EventProcessor
from server.storage import Storage


def make_uuid4() -> str:
    return str(uuid.uuid4())


class TestVariant27System(unittest.TestCase):
    def setUp(self) -> None:
        fd, self.db_path = tempfile.mkstemp(prefix="transit_test_", suffix=".db")
        os.close(fd)
        self.published: list[tuple[str, str, int]] = []
        self.settings = Settings(
            aio_username="nazarii_pzir",
            aio_key="test_key",
            mqtt_use_tls=False,
            device_id="transit-27",
            max_event_age_s=120.0,
            cmd_ttl_s=15,
            db_path=self.db_path,
        )
        self.storage = Storage(self.db_path)
        self.processor = EventProcessor(
            settings=self.settings,
            storage=self.storage,
            publish_fn=lambda t, p, q: self.published.append((t, p, q)),
        )
        self.base_now = datetime(2026, 12, 12, 16, 0, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.processor.stop()
        for ext in ("", "-wal", "-shm"):
            p = self.db_path + ext
            if os.path.exists(p):
                os.remove(p)

    def _make_payload(
        self,
        value: Any,
        obs_dt: datetime,
        event_id: str | None = None,
        device_id: str = "transit-27",
        unit: str = "C",
        led_state: bool | None = False,
    ) -> str:
        doc: dict[str, object] = {
            "schema_version": 1,
            "event_id": event_id or make_uuid4(),
            "device_id": device_id,
            "observed_at": obs_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "metric": "temperature",
            "value": value,
            "unit": unit,
            "source": "simulated",
        }
        if led_state is not None:
            doc["led_state"] = led_state
        return json.dumps({"value": json.dumps(doc)})

    def test_T1_cumulative_violation_triggers_alarm_on(self) -> None:
        for i in range(61):
            t = self.base_now + timedelta(seconds=i * 5)
            res = self.processor.process_telemetry_message(
                self.settings.topic_telemetry,
                self._make_payload(9.5, t, led_state=False),
                now_utc=t,
            )
            if i < 60:
                self.assertFalse(res["alarm_on"])
            else:
                self.assertTrue(res["alarm_on"])
                self.assertEqual(res["accumulated_violation_s"], 300.0)
                self.assertIsNotNone(res["command"])
                self.assertEqual(res["command"]["action"], "alarm_on")
                self.assertEqual(res["command"]["device_id"], "transit-27")

    def test_T2_exact_threshold_does_not_accumulate(self) -> None:
        for i in range(10):
            t = self.base_now + timedelta(seconds=i * 5)
            res = self.processor.process_telemetry_message(
                self.settings.topic_telemetry,
                self._make_payload(8.0, t, led_state=False),
                now_utc=t,
            )
            self.assertEqual(res["accumulated_violation_s"], 0.0)
            self.assertFalse(res["alarm_on"])

    def test_T3_hysteresis_recovery_requires_two_samples_below_7(self) -> None:
        # Доводимо до тривоги
        for i in range(61):
            t = self.base_now + timedelta(seconds=i * 5)
            self.processor.process_telemetry_message(
                self.settings.topic_telemetry,
                self._make_payload(10.0, t, led_state=(i == 60)),
                now_utc=t,
            )
        t_after = self.base_now + timedelta(seconds=305)
        r1 = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(7.0, t_after, led_state=True),
            now_utc=t_after,
        )
        self.assertTrue(r1["alarm_on"])

        r2 = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(6.9, t_after + timedelta(seconds=5), led_state=True),
            now_utc=t_after + timedelta(seconds=5),
        )
        self.assertTrue(r2["alarm_on"])
        self.assertEqual(r2["recovery_streak"], 1)

        r3 = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(6.8, t_after + timedelta(seconds=10), led_state=True),
            now_utc=t_after + timedelta(seconds=10),
        )
        self.assertFalse(r3["alarm_on"])
        self.assertEqual(r3["accumulated_violation_s"], 0.0)
        self.assertEqual(r3["command"]["action"], "alarm_off")

    def test_T4_duplicate_event_id_is_ignored(self) -> None:
        fixed_uuid = make_uuid4()
        t0 = self.base_now
        t1 = self.base_now + timedelta(seconds=5)
        self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t0, event_id=make_uuid4()),
            now_utc=t0,
        )
        r_first = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t1, event_id=fixed_uuid),
            now_utc=t1,
        )
        r_dup = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t1, event_id=fixed_uuid),
            now_utc=t1,
        )
        self.assertEqual(r_first["accumulated_violation_s"], 5.0)
        self.assertEqual(r_dup["status"], "duplicate")
        self.assertEqual(self.storage.load_state("transit-27").accumulated_violation_s, 5.0)

    def test_T5_invalid_value_unit_or_non_uuid4_rejected(self) -> None:
        r_str = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload("not-a-number", self.base_now),
            now_utc=self.base_now,
        )
        r_unit = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, self.base_now, unit="F"),
            now_utc=self.base_now,
        )
        # Некоректний UUID (версія 1 замість 4 або довільний рядок) має бути відхилений
        r_bad_uuid = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, self.base_now, event_id="evt-not-a-uuid-v4"),
            now_utc=self.base_now,
        )
        self.assertEqual(r_str["status"], "rejected")
        self.assertEqual(r_unit["status"], "rejected")
        self.assertEqual(r_bad_uuid["status"], "rejected")
        self.assertEqual(self.storage.get_rejected_count(), 3)

    def test_T6_adafruit_topic_and_device_id_mismatch_rejected(self) -> None:
        # 1. Невідповідність каналу Adafruit IO (інший feed замість transit-telemetry)
        r_wrong_feed = self.processor.process_telemetry_message(
            "nazarii_pzir/feeds/other-feed",
            self._make_payload(10.0, self.base_now),
            now_utc=self.base_now,
        )
        # 2. Невідповідність власника акаунту Adafruit IO
        r_wrong_owner = self.processor.process_telemetry_message(
            "stranger_user/feeds/transit-telemetry",
            self._make_payload(10.0, self.base_now),
            now_utc=self.base_now,
        )
        # 3. Невідповідність device_id у тілі JSON
        r_wrong_dev = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, self.base_now, device_id="transit-99"),
            now_utc=self.base_now,
        )
        self.assertEqual(r_wrong_feed["status"], "rejected")
        self.assertEqual(r_wrong_owner["status"], "rejected")
        self.assertEqual(r_wrong_dev["status"], "rejected")

    def test_T7_command_timeout_transitions_to_unknown(self) -> None:
        short_settings = Settings(
            aio_username="nazarii_pzir",
            mqtt_use_tls=False,
            cmd_ttl_s=1,
            db_path=self.db_path,
        )
        proc = EventProcessor(
            settings=short_settings,
            storage=self.storage,
            publish_fn=lambda t, p, q: None,
        )
        cmd = proc.issue_command("alarm_on", now_utc=datetime.now(timezone.utc) - timedelta(seconds=2))
        expired = self.storage.expire_overdue_commands()
        self.assertIn(cmd["command_id"], expired)
        self.assertEqual(self.storage.get_command(cmd["command_id"])["status"], "unknown")

    def test_T8_link_gap_capped_and_ack_led_state_verified(self) -> None:
        t0 = self.base_now
        t1 = t0 + timedelta(seconds=100)  # Розрив 100 с -> обмежується до dt_max = 30 с
        self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t0),
            now_utc=t0,
        )
        r = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t1),
            now_utc=t1,
        )
        self.assertEqual(r["accumulated_violation_s"], 30.0)

        # Перевірка ACK із перевіркою led_state
        cmd = self.processor.issue_command("alarm_on", now_utc=t1)
        # Невідповідний led_state (false замість true) не підтверджує команду
        bad_ack = json.dumps({
            "command_id": cmd["command_id"],
            "device_id": "transit-27",
            "status": "applied",
            "led_state": False,
            "ack_at": t1.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        ok_bad, detail_bad = self.processor.process_ack_message(self.settings.topic_ack, bad_ack)
        self.assertFalse(ok_bad)
        self.assertIn("led_state_mismatch", detail_bad)
        self.assertEqual(self.storage.get_command(cmd["command_id"])["status"], "sent")

        # Валідний ACK із led_state=True переводить у applied; повторний дубль ігнорується
        good_ack = json.dumps({
            "command_id": cmd["command_id"],
            "device_id": "transit-27",
            "status": "applied",
            "led_state": True,
            "ack_at": t1.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        ok_good, _ = self.processor.process_ack_message(self.settings.topic_ack, good_ack)
        ok_dup, _ = self.processor.process_ack_message(self.settings.topic_ack, good_ack)
        self.assertTrue(ok_good)
        self.assertFalse(ok_dup)
        self.assertEqual(self.storage.get_command(cmd["command_id"])["status"], "applied")

    def test_T9_stale_timestamp_rejected(self) -> None:
        obs_old = self.base_now - timedelta(seconds=180)
        r = self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(12.0, obs_old),
            now_utc=self.base_now,
        )
        self.assertEqual(r["status"], "rejected")

    def test_T10_state_persists_across_restart_and_reconciles_led(self) -> None:
        t0 = self.base_now
        t1 = t0 + timedelta(seconds=5)
        self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t0),
            now_utc=t0,
        )
        self.processor.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t1),
            now_utc=t1,
        )
        # Імітація перезапуску сервера з тією самою БД SQLite
        restarted = EventProcessor(
            settings=self.settings,
            storage=Storage(self.db_path),
            publish_fn=lambda t, p, q: self.published.append((t, p, q)),
        )
        t2 = t1 + timedelta(seconds=5)
        r2 = restarted.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t2),
            now_utc=t2,
        )
        self.assertEqual(r2["accumulated_violation_s"], 10.0)

        # Доводимо до тривоги (alarm_on=True), підтверджуємо ACK, потім імітуємо ребут ESP32 зі скинутим LED (led_state=False)
        for step in range(1, 59):
            ts = t2 + timedelta(seconds=step * 5)
            out = restarted.process_telemetry_message(
                self.settings.topic_telemetry,
                self._make_payload(10.0, ts, led_state=(step == 58)),
                now_utc=ts,
            )
            if out.get("command"):
                cmd_id = out["command"]["command_id"]
                restarted.process_ack_message(
                    self.settings.topic_ack,
                    json.dumps({
                        "command_id": cmd_id,
                        "device_id": "transit-27",
                        "status": "applied",
                        "led_state": True,
                        "ack_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }),
                )

        # Наступний пакет після перезавантаження ESP32 прийшов з led_state=False при активній тривозі -> авто-корекція!
        t_reboot = t2 + timedelta(seconds=59 * 5)
        r_rec = restarted.process_telemetry_message(
            self.settings.topic_telemetry,
            self._make_payload(10.0, t_reboot, led_state=False),
            now_utc=t_reboot,
        )
        self.assertTrue(r_rec["reconciled"])
        self.assertIsNotNone(r_rec["command"])
        self.assertEqual(r_rec["command"]["action"], "alarm_on")


if __name__ == "__main__":
    unittest.main(verbosity=2)
