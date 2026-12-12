from __future__ import annotations

import json
import ssl
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

try:
    import paho.mqtt.client as mqtt
except ModuleNotFoundError:
    mqtt = None  # type: ignore[assignment]

from server.config import Settings
from server.contract import ContractValidationError, validate_ack, validate_telemetry
from server.policy import advance_policy
from server.storage import Storage


class EventProcessor:
    def __init__(
        self,
        settings: Settings,
        storage: Storage,
        publish_fn: Callable[[str, str, int], None] | None = None,
    ) -> None:
        self.settings = settings
        self.storage = storage
        self._publish_fn = publish_fn
        self._stop_event = threading.Event()
        self._watcher_thread: threading.Thread | None = None
        self.is_connected = False

        self.client = None
        if mqtt is not None:
            self.client = mqtt.Client(
                mqtt.CallbackAPIVersion.VERSION2,
                client_id=f"py-processor-{settings.device_id}-{uuid.uuid4().hex[:6]}",
            )
            if settings.aio_username:
                self.client.username_pw_set(settings.aio_username, settings.aio_key)
            if settings.mqtt_use_tls:
                self.client.tls_set(cert_reqs=ssl.CERT_REQUIRED)

            self.client.on_connect = self._on_connect
            self.client.on_disconnect = self._on_disconnect
            self.client.on_message = self._on_message

    def _publish(self, topic: str, payload: str, qos: int = 1) -> None:
        if self._publish_fn is not None:
            self._publish_fn(topic, payload, qos)
            return
        self.client.publish(topic, payload, qos=qos)

    def _on_connect(self, client: mqtt.Client, _userdata: Any, _flags: Any, reason_code: Any, _props: Any) -> None:
        self.is_connected = True
        print(f"[MQTT] Connected to {self.settings.mqtt_host}:{self.settings.mqtt_port} rc={reason_code}")
        client.subscribe(self.settings.topic_telemetry, qos=1)
        client.subscribe(self.settings.topic_ack, qos=1)

    def _on_disconnect(self, _client: mqtt.Client, _userdata: Any, _flags: Any, reason_code: Any, _props: Any) -> None:
        self.is_connected = False
        print(f"[MQTT] Disconnected rc={reason_code}")

    def _on_message(self, _client: mqtt.Client, _userdata: Any, msg: mqtt.MQTTMessage) -> None:
        raw_text = msg.payload.decode("utf-8", errors="replace")
        if msg.topic == self.settings.topic_telemetry:
            self.process_telemetry_message(msg.topic, raw_text)
        elif msg.topic == self.settings.topic_ack:
            self.process_ack_message(msg.topic, raw_text)

    def issue_command(
        self,
        action: str,
        now_utc: datetime | None = None,
        trigger_event_id: str | None = None,
        accumulated_s: float | None = None,
        is_reconcile: bool = False,
    ) -> dict[str, Any]:
        ref_now = now_utc or datetime.now(timezone.utc)
        expires_dt = ref_now + timedelta(seconds=self.settings.cmd_ttl_s)
        issued_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        command_id = f"cmd-{uuid.uuid4().hex[:10]}"

        cmd_payload = {
            "command_id": command_id,
            "device_id": self.settings.device_id,
            "action": action,
            "issued_at": issued_iso,
            "expires_at": expires_iso,
        }
        compact_cmd = json.dumps(cmd_payload, separators=(",", ":"))
        self.storage.save_command(
            command_id=command_id,
            device_id=self.settings.device_id,
            action=action,
            status="sent",
            issued_at=issued_iso,
            expires_at=expires_iso,
        )
        self._publish(self.settings.topic_command, compact_cmd, 1)

        ev_ref = trigger_event_id or "-"
        mode_note = "state_reconcile, " if is_reconcile else ""
        self.storage.append_audit_log(
            device_id=self.settings.device_id,
            stage="COMMAND SENT",
            correlation_id=command_id,
            observed_at=issued_iso,
            accumulated_s=accumulated_s,
            target_s=self.settings.target_duration_s,
            details=f"id={command_id} action={action} ({mode_note}trigger_event={ev_ref}) | {compact_cmd}",
            logged_at=issued_iso,
        )
        print(f"[COMMAND SENT] id={command_id} device={self.settings.device_id} action={action} expires_at={expires_iso}")
        return cmd_payload

    def process_telemetry_message(
        self,
        topic: str,
        raw_payload: str,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        try:
            parsed = json.loads(raw_payload)
            if isinstance(parsed, dict) and isinstance(parsed.get("value"), str):
                parsed = json.loads(parsed["value"])
        except (json.JSONDecodeError, TypeError) as exc:
            reason = f"Некоректний JSON: {exc}"
            self.storage.record_rejected(topic, reason, raw_payload)
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="REJECTED",
                correlation_id="invalid-json",
                details=reason,
            )
            print(f"[REJECTED] {reason}")
            return {"status": "rejected", "reason": reason}

        try:
            event = validate_telemetry(
                payload=parsed,
                topic=topic,
                expected_device_id=self.settings.device_id,
                expected_topic=self.settings.topic_telemetry,
                now_utc=now_utc,
                max_age_s=self.settings.max_event_age_s,
            )
        except ContractValidationError as exc:
            reason = str(exc)
            self.storage.record_rejected(topic, reason, raw_payload)
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="REJECTED",
                correlation_id=str(parsed.get("event_id", "invalid")),
                details=reason,
            )
            print(f"[REJECTED] {reason}")
            return {"status": "rejected", "reason": reason}

        rx_iso = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        inserted = self.storage.insert_event(event, received_at=rx_iso)
        if not inserted:
            print(f"[DUPLICATE] Ignored duplicate event_id={event['event_id']}")
            return {"status": "duplicate", "event_id": event["event_id"]}

        prev_state = self.storage.load_state(self.settings.device_id)
        new_state, action = advance_policy(
            state=prev_state,
            value=event["value"],
            observed_dt=event["observed_dt"],
            threshold_c=self.settings.threshold_c,
            hysteresis_c=self.settings.hysteresis_c,
            target_duration_s=self.settings.target_duration_s,
            max_sample_gap_s=self.settings.max_sample_gap_s,
            recovery_samples=self.settings.recovery_samples,
        )
        self.storage.save_state(
            self.settings.device_id,
            new_state,
            reported_led_state=event.get("led_state"),
        )

        led_bool = event.get("led_state")
        gpio_str = f"GPIO2={1 if led_bool else 0}" if led_bool is not None else "GPIO2=-"
        trigger_note = ""
        if action == "alarm_on":
            trigger_note = " -> ALARM TRIGGERED"
        elif action == "alarm_off":
            trigger_note = " -> RECOVERY TRIGGERED"

        wokwi_json = json.dumps(
            {
                "schema_version": 1,
                "event_id": event["event_id"],
                "device_id": event["device_id"],
                "observed_at": event["observed_at"],
                "metric": "temperature",
                "value": event["value"],
                "unit": "C",
                "source": event["source"],
                "led_state": led_bool,
            },
            separators=(",", ":"),
        )

        self.storage.append_audit_log(
            device_id=self.settings.device_id,
            stage="TELEMETRY SENT",
            correlation_id=event["event_id"],
            observed_at=event["observed_at"],
            temp_c=event["value"],
            accumulated_s=new_state.accumulated_violation_s,
            target_s=self.settings.target_duration_s,
            led_state=led_bool,
            details=(
                f"acc={new_state.accumulated_violation_s:.0f}/{self.settings.target_duration_s:.0f}s "
                f"(streak={new_state.recovery_streak}, {gpio_str}){trigger_note} | {wokwi_json}"
            ),
            logged_at=rx_iso,
        )

        print(
            f"[EVENT] id={event['event_id'][:8]}... T={event['value']:.2f}°C "
            f"violation_acc={new_state.accumulated_violation_s:.0f}/{self.settings.target_duration_s:.0f}s "
            f"alarm={new_state.alarm_on} hw_led={led_bool}"
        )

        self._publish(self.settings.topic_chart, f"{event['value']:.2f}", 0)

        issued_cmd: dict[str, Any] | None = None
        reconciled = False
        if action is not None:
            issued_cmd = self.issue_command(
                action=action,
                now_utc=now_utc,
                trigger_event_id=event["event_id"],
                accumulated_s=new_state.accumulated_violation_s,
                is_reconcile=False,
            )
        elif (
            led_bool is not None
            and led_bool != new_state.alarm_on
            and not self.storage.has_pending_command(self.settings.device_id)
        ):
            reconcile_action = "alarm_on" if new_state.alarm_on else "alarm_off"
            print(
                f"[STATE RECONCILE] Hardware led_state={led_bool} != "
                f"expected alarm_on={new_state.alarm_on} -> issuing {reconcile_action}"
            )
            issued_cmd = self.issue_command(
                action=reconcile_action,
                now_utc=now_utc,
                trigger_event_id=event["event_id"],
                accumulated_s=new_state.accumulated_violation_s,
                is_reconcile=True,
            )
            reconciled = True

        return {
            "status": "processed",
            "event_id": event["event_id"],
            "alarm_on": new_state.alarm_on,
            "accumulated_violation_s": new_state.accumulated_violation_s,
            "recovery_streak": new_state.recovery_streak,
            "command": issued_cmd,
            "reconciled": reconciled,
        }

    def process_ack_message(self, topic: str, raw_payload: str) -> tuple[bool, str]:
        try:
            parsed = json.loads(raw_payload)
            if isinstance(parsed, dict) and isinstance(parsed.get("value"), str):
                parsed = json.loads(parsed["value"])
            ack = validate_ack(
                payload=parsed,
                topic=topic,
                expected_device_id=self.settings.device_id,
                expected_topic=self.settings.topic_ack,
            )
        except (json.JSONDecodeError, TypeError, ContractValidationError) as exc:
            reason = f"Некоректний ACK: {exc}"
            self.storage.record_rejected(topic, reason, raw_payload)
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="CMD REJECTED",
                correlation_id="invalid-ack",
                details=reason,
            )
            print(f"[ACK REJECTED] {reason}")
            return False, reason

        cmd = self.storage.get_command(ack["command_id"])
        if cmd is None:
            print(f"[ACK IGNORED] Unknown command_id={ack['command_id']}")
            return False, "unknown_command"

        ack_json = json.dumps(
            {
                "command_id": ack["command_id"],
                "device_id": ack["device_id"],
                "status": ack["status"],
                "led_state": ack["led_state"],
                "ack_at": ack["ack_at"],
            },
            separators=(",", ":"),
        )
        gpio_str = f"GPIO2={1 if ack['led_state'] else 0}"

        if ack["status"] == "expired":
            updated = self.storage.mark_command_unknown(
                command_id=ack["command_id"],
                ack_at=ack["ack_at"],
                ack_led_state=ack["led_state"],
            )
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="CMD EXPIRED",
                correlation_id=ack["command_id"],
                observed_at=ack["ack_at"],
                led_state=ack["led_state"],
                details=f"Command {ack['command_id']} expired ({gpio_str})",
            )
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="ACK SENT",
                correlation_id=ack["command_id"],
                observed_at=ack["ack_at"],
                led_state=ack["led_state"],
                details=ack_json,
            )
            print(f"[ACK EXPIRED] Device reported expired command_id={ack['command_id']} updated={updated}")
            return False, "device_reported_expired"

        expected_led = cmd["action"] == "alarm_on"
        ok, detail = self.storage.apply_command_ack(
            command_id=ack["command_id"],
            ack_at=ack["ack_at"],
            led_state=ack["led_state"],
            expected_led_state=expected_led,
        )
        if ok:
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="CMD APPLIED",
                correlation_id=ack["command_id"],
                observed_at=ack["ack_at"],
                led_state=ack["led_state"],
                details=f"{ack['command_id']} -> {cmd['action']} ({gpio_str}, saved to NVS)",
            )
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="ACK SENT",
                correlation_id=ack["command_id"],
                observed_at=ack["ack_at"],
                led_state=ack["led_state"],
                details=ack_json,
            )
            print(
                f"[ACK APPLIED] command_id={ack['command_id']} device={ack['device_id']} "
                f"led_state={ack['led_state']} ack_at={ack['ack_at']}"
            )
        else:
            self.storage.append_audit_log(
                device_id=self.settings.device_id,
                stage="CMD REJECTED",
                correlation_id=ack["command_id"],
                observed_at=ack["ack_at"],
                led_state=ack["led_state"],
                details=f"Невідповідність ACK ({detail}) | {ack_json}",
            )
            print(f"[ACK REJECTED] command_id={ack['command_id']} detail={detail}")
        return ok, detail

    def _timeout_watcher_loop(self) -> None:
        while not self._stop_event.is_set():
            expired = self.storage.expire_overdue_commands()
            for cmd_id in expired:
                self.storage.append_audit_log(
                    device_id=self.settings.device_id,
                    stage="TIMEOUT",
                    correlation_id=cmd_id,
                    details=f"Command {cmd_id} exceeded TTL ({self.settings.cmd_ttl_s:.0f}s) -> unknown",
                )
                print(f"[TIMEOUT] Command {cmd_id} exceeded TTL ({self.settings.cmd_ttl_s}s) -> unknown")
            self._stop_event.wait(1.0)

    def start(self) -> None:
        self._stop_event.clear()
        self._watcher_thread = threading.Thread(target=self._timeout_watcher_loop, daemon=True)
        self._watcher_thread.start()
        self.client.connect(self.settings.mqtt_host, self.settings.mqtt_port, keepalive=60)
        self.client.loop_start()

    def stop(self) -> None:
        self._stop_event.set()
        if self.client is not None:
            try:
                self.client.loop_stop()
                self.client.disconnect()
            except Exception:
                pass
        if self._watcher_thread is not None:
            self._watcher_thread.join(timeout=2.0)