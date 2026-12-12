from __future__ import annotations

import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from server.config import Settings
from server.processor import EventProcessor
from server.storage import Storage


class TransitHttpServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        settings: Settings,
        storage: Storage,
        processor: EventProcessor,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.settings = settings
        self.storage = storage
        self.processor = processor


class TransitRequestHandler(BaseHTTPRequestHandler):
    server: TransitHttpServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status_code: int, body: Any) -> None:
        raw = json.dumps(body, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        dev_id = self.server.settings.device_id
        prefix = f"/api/devices/{dev_id}"

        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "device_id": dev_id,
                    "mqtt_connected": self.server.processor.is_connected,
                },
            )
            return

        if parsed.path == f"{prefix}/latest":
            latest = self.server.storage.get_latest_event(dev_id)
            self._send_json(200, latest or {"device_id": dev_id, "message": "No events yet"})
            return

        if parsed.path == f"{prefix}/state":
            st = self.server.storage.load_state(dev_id)
            payload = asdict(st)
            payload["device_id"] = dev_id
            payload["target_duration_s"] = self.server.settings.target_duration_s
            payload["threshold_c"] = self.server.settings.threshold_c
            payload["hysteresis_c"] = self.server.settings.hysteresis_c
            self._send_json(200, payload)
            return

        if parsed.path == f"{prefix}/events":
            qs = parse_qs(parsed.query)
            limit = max(1, min(200, int(qs.get("limit", ["30"])[0])))
            self._send_json(200, self.server.storage.get_recent_events(dev_id, limit=limit))
            return

        if parsed.path == f"{prefix}/commands":
            qs = parse_qs(parsed.query)
            limit = max(1, min(100, int(qs.get("limit", ["15"])[0])))
            self._send_json(200, self.server.storage.get_recent_commands(dev_id, limit=limit))
            return

        if parsed.path == "/":
            self._send_html(self._render_dashboard(dev_id))
            return

        self._send_json(404, {"error": "Not Found"})

    @staticmethod
    def _render_dashboard(device_id: str) -> str:
        return f"""<!doctype html>
<html lang="uk">
<head>
  <meta charset="utf-8" />
  <title>Транзитний моніторинг ({device_id})</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 24px; }}
    .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: #1e293b; padding: 16px; border-radius: 10px; border: 1px solid #334155; }}
    .val {{ font-size: 28px; font-weight: 700; margin: 6px 0; }}
    .alarm {{ color: #f87171; }} .ok {{ color: #4ade80; }}
    h3 {{ margin-top: 24px; margin-bottom: 10px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid #334155; text-align: left; font-size: 14px; }}
  </style>
</head>
<body>
  <h2>Транзитний моніторинг рефрижератора (Варіант 27)</h2>
  <p>Вузол: <b>{device_id}</b> | Правило: &gt; 8.0 °C сумарно 300 с (5 хв) | Гістерезис: &lt; 7.0 °C (2x)</p>
  <div class="grid">
    <div class="card"><div>ОСТАННЯ ТЕМПЕРАТУРА</div><div class="val" id="temp">--</div><div id="obs">--</div></div>
    <div class="card"><div>НАКОПИЧЕНЕ ПОРУШЕННЯ</div><div class="val" id="acc">--</div><div id="streak">--</div></div>
    <div class="card"><div>СТАН РЕЖИМУ</div><div class="val" id="mode">--</div><div id="cmdinfo">--</div></div>
  </div>
  <h3>Останні значення температури</h3>
  <table><thead><tr><th>Час виміру (UTC)</th><th>Температура (°C)</th><th>HW LED</th><th>Джерело</th><th>Event ID</th></tr></thead><tbody id="temps"></tbody></table>
  <h3>Журнал команд та ACK</h3>
  <table><thead><tr><th>Command ID</th><th>Дія</th><th>Статус</th><th>LED ACK</th><th>Видано (UTC)</th><th>Дедлайн</th><th>ACK (UTC)</th></tr></thead><tbody id="cmds"></tbody></table>
  <script>
    async function refresh() {{
      const [latest, state, events, cmds] = await Promise.all([
        fetch('/api/devices/{device_id}/latest').then(r => r.json()),
        fetch('/api/devices/{device_id}/state').then(r => r.json()),
        fetch('/api/devices/{device_id}/events?limit=10').then(r => r.json()),
        fetch('/api/devices/{device_id}/commands?limit=10').then(r => r.json())
      ]);
      if (latest.value !== undefined) {{
        document.getElementById('temp').textContent = latest.value.toFixed(2) + ' °C';
        document.getElementById('obs').textContent = 'observed: ' + latest.observed_at + ' | hw_led: ' + latest.led_state;
      }}
      document.getElementById('acc').textContent = Math.round(state.accumulated_violation_s) + ' / ' + state.target_duration_s + ' с';
      document.getElementById('streak').textContent = 'recovery_streak: ' + state.recovery_streak;
      const m = document.getElementById('mode');
      m.textContent = state.alarm_on ? 'ПОРУШЕННЯ (ALARM)' : 'НОРМА';
      m.className = 'val ' + (state.alarm_on ? 'alarm' : 'ok');
      document.getElementById('temps').innerHTML = Array.isArray(events) ? events.map(e =>
        `<tr><td>${{e.observed_at}}</td><td><b>${{Number(e.value).toFixed(2)}} °C</b></td><td>${{e.led_state ?? '-'}}</td><td>${{e.source ?? '-'}}</td><td>${{(e.event_id || '').slice(0, 8)}}...</td></tr>`
      ).join('') : '';
      document.getElementById('cmds').innerHTML = Array.isArray(cmds) ? cmds.map(c =>
        `<tr><td>${{c.command_id}}</td><td>${{c.action}}</td><td><b>${{c.status}}</b></td><td>${{c.ack_led_state}}</td><td>${{c.issued_at}}</td><td>${{c.expires_at}}</td><td>${{c.ack_at || '-'}}</td></tr>`
      ).join('') : '';
    }}
    refresh(); setInterval(refresh, 2500);
  </script>
</body>
</html>"""


def run_http_server(settings: Settings, storage: Storage, processor: EventProcessor) -> None:
    srv = TransitHttpServer(
        (settings.http_host, settings.http_port),
        TransitRequestHandler,
        settings=settings,
        storage=storage,
        processor=processor,
    )
    srv.serve_forever()