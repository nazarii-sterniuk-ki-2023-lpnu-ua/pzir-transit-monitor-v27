from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from server.config import Settings
from server.processor import EventProcessor
from server.storage import Storage

AUTH_USER = os.getenv("DASHBOARD_USER", "admin")
AUTH_PASS = os.getenv("DASHBOARD_PASS", "transit27")
AUTH_SECRET = os.getenv("DASHBOARD_SECRET") or secrets.token_hex(32)
SESSION_COOKIE_NAME = "transit_session"

STAGE_MAP = {
    "TELEMETRY_ACCUM": "TELEMETRY SENT",
    "TELEMETRY_ALARM_ACTIVE": "TELEMETRY SENT",
    "ALARM_TRIGGERED": "TELEMETRY SENT",
    "RECOVERY_TRIGGERED": "TELEMETRY SENT",
    "COMMAND_SENT": "COMMAND SENT",
    "COMMAND_RECONCILE": "COMMAND SENT",
    "ESP32_ACK_APPLIED": "CMD APPLIED / ACK SENT",
    "ESP32_ACK_EXPIRED": "CMD EXPIRED / ACK SENT",
    "ESP32_ACK_MISMATCH": "CMD REJECTED",
    "ACK_REJECTED": "CMD REJECTED",
    "COMMAND_TIMEOUT": "TIMEOUT",
}


def _normalize_stage(stage: str) -> str:
    return STAGE_MAP.get(stage, stage)


def _make_session_token(username: str) -> str:
    payload = base64.urlsafe_b64encode(username.encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_session_token(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    payload, sig = token.split(".", 1)
    expected_sig = hmac.new(
        AUTH_SECRET.encode("utf-8"), payload.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    padded = payload + "=" * (-len(payload) % 4)
    try:
        username = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except Exception:
        return None
    if not hmac.compare_digest(username, AUTH_USER):
        return None
    return username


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

    def _get_session_user(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        if morsel is None:
            return None
        return _verify_session_token(morsel.value)

    def _send_json(
        self,
        status_code: int,
        body: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(body, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(
        self,
        html: str,
        status_code: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = html.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(max(0, min(length, 16384))).decode("utf-8", errors="replace")

        if parsed.path == "/api/auth/login":
            try:
                data = json.loads(raw_body or "{}")
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Некоректний JSON"})
                return
            user = str(data.get("username", "")).strip()
            pwd = str(data.get("password", ""))
            user_ok = hmac.compare_digest(user, AUTH_USER)
            pass_ok = hmac.compare_digest(pwd, AUTH_PASS)
            if not (user_ok and pass_ok):
                self._send_json(401, {"error": "Невірний логін або пароль"})
                return
            token = _make_session_token(AUTH_USER)
            cookie_val = (
                f"{SESSION_COOKIE_NAME}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400"
            )
            self._send_json(
                200,
                {"authenticated": True, "user": AUTH_USER},
                extra_headers={"Set-Cookie": cookie_val},
            )
            return

        if parsed.path == "/api/auth/logout":
            cookie_val = f"{SESSION_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
            self._send_json(
                200,
                {"authenticated": False},
                extra_headers={"Set-Cookie": cookie_val},
            )
            return

        self._send_json(404, {"error": "Not Found"})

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

        user = self._get_session_user()

        if parsed.path == "/api/auth/me":
            if not user:
                self._send_json(401, {"authenticated": False})
                return
            self._send_json(200, {"authenticated": True, "user": user})
            return

        if parsed.path == "/":
            if not user:
                self._send_html(self._render_login_page(dev_id), status_code=200)
                return
            self._send_html(self._render_dashboard(dev_id, user), status_code=200)
            return

        if not user:
            self._send_json(401, {"error": "Unauthorized"})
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
            limit = max(1, min(200, int(qs.get("limit", ["10"])[0])))
            self._send_json(200, self.server.storage.get_recent_events(dev_id, limit=limit))
            return

        if parsed.path == f"{prefix}/commands":
            qs = parse_qs(parsed.query)
            limit = max(1, min(100, int(qs.get("limit", ["10"])[0])))
            self._send_json(200, self.server.storage.get_recent_commands(dev_id, limit=limit))
            return

        if parsed.path == f"{prefix}/logs":
            qs = parse_qs(parsed.query)
            limit = max(1, min(300, int(qs.get("limit", ["10"])[0])))
            rows = self.server.storage.get_recent_logs(dev_id, limit=limit)
            for r in rows:
                r["stage"] = _normalize_stage(str(r.get("stage", "")))
            self._send_json(200, rows)
            return

        if parsed.path == f"{prefix}/logs.txt":
            qs = parse_qs(parsed.query)
            archive_only = qs.get("archive_only", ["0"])[0] == "1"
            logs = self.server.storage.get_all_logs(
                dev_id,
                skip_latest=10 if archive_only else 0,
            )
            lines = [
                f"{row.get('observed_at') or row['logged_at']} [{_normalize_stage(str(row['stage']))}] "
                f"[corr={row['correlation_id']}] "
                f"[led={row['led_state'] if row['led_state'] is not None else '-'}] {row['details']}"
                for row in logs
            ]
            txt_raw = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
            filename = (
                f"archive_log_{dev_id}.txt" if archive_only else f"correlated_log_{dev_id}.txt"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(txt_raw)))
            self.end_headers()
            self.wfile.write(txt_raw)
            return

        self._send_json(404, {"error": "Not Found"})

    @staticmethod
    def _render_login_page(device_id: str) -> str:
        return f"""<!doctype html>
<html lang="uk">
<head>
  <meta charset="utf-8" />
  <title>Вхід — Транзитний моніторинг ({device_id})</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; min-height: 90vh; margin: 0; }}
    .box {{ width: 100%; max-width: 360px; background: #1e293b; padding: 24px; border-radius: 12px; border: 1px solid #334155; }}
    h2 {{ margin: 0 0 8px 0; font-size: 20px; }}
    p.sub {{ margin: 0 0 18px 0; color: #94a3b8; font-size: 13px; }}
    label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
    input {{ width: 100%; box-sizing: border-box; padding: 10px 12px; margin-bottom: 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px; }}
    button {{ width: 100%; padding: 10px 14px; border: none; border-radius: 8px; background: #2563eb; color: #fff; font-weight: 600; font-size: 14px; cursor: pointer; }}
    button:hover {{ background: #1d4ed8; }}
    .err {{ color: #f87171; font-size: 13px; margin-top: 8px; min-height: 18px; }}
  </style>
</head>
<body>
  <div class="box">
    <h2>Вхід у систему</h2>
    <p class="sub">Вузол: <b>{device_id}</b> • Перевірка оператора</p>
    <form id="loginForm">
      <label for="username">Логін</label>
      <input id="username" name="username" type="text" autocomplete="username" required />
      <label for="password">Пароль</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button type="submit">Увійти</button>
      <div class="err" id="errMsg"></div>
    </form>
  </div>
  <script>
    document.getElementById('loginForm').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const err = document.getElementById('errMsg');
      err.textContent = '';
      const username = document.getElementById('username').value.trim();
      const password = document.getElementById('password').value;
      const res = await fetch('/api/auth/login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ username, password }})
      }});
      if (res.ok) {{
        window.location.reload();
      }} else {{
        const data = await res.json().catch(() => ({{}}));
        err.textContent = data.error || 'Помилка входу';
      }}
    }});
  </script>
</body>
</html>"""

    @staticmethod
    def _render_dashboard(device_id: str, user: str) -> str:
        return f"""<!doctype html>
<html lang="uk">
<head>
  <meta charset="utf-8" />
  <title>Транзитний моніторинг ({device_id})</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 24px; }}
    .topbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 8px; }}
    .userbar {{ display: flex; align-items: center; gap: 10px; font-size: 13px; color: #cbd5e1; }}
    .badge {{ background: #1e293b; border: 1px solid #334155; padding: 5px 10px; border-radius: 8px; }}
    .btn {{ display: inline-block; padding: 6px 12px; border-radius: 8px; border: 1px solid #475569; background: #1e293b; color: #f8fafc; cursor: pointer; font-size: 13px; text-decoration: none; }}
    .btn:hover {{ background: #334155; }}
    .btn-group {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .settings-panel {{ display: flex; flex-wrap: wrap; align-items: center; gap: 16px; background: #1e293b; padding: 12px 16px; border-radius: 10px; border: 1px solid #334155; margin-bottom: 20px; font-size: 14px; }}
    .settings-panel label {{ display: flex; align-items: center; gap: 6px; color: #cbd5e1; }}
    select {{ background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 6px; padding: 5px 8px; }}
    .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }}
    @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{ background: #1e293b; padding: 16px; border-radius: 10px; border: 1px solid #334155; }}
    .val {{ font-size: 28px; font-weight: 700; margin: 6px 0; }}
    .alarm {{ color: #f87171; }} .ok {{ color: #4ade80; }}
    .section-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-top: 24px; margin-bottom: 10px; }}
    .section-head h3 {{ margin: 0; }}
    .hint {{ font-size: 12px; color: #94a3b8; margin-top: 2px; }}
    h3 {{ margin-top: 24px; margin-bottom: 10px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 9px 12px; border-bottom: 1px solid #334155; text-align: left; font-size: 13px; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
    .st-pill {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-weight: 600; font-size: 11px; background: #334155; }}
    .st-alarm {{ background: #7f1d1d; color: #fecaca; }}
    .st-cmd {{ background: #1e3a8a; color: #bfdbfe; }}
    .st-ack {{ background: #14532d; color: #bbf7d0; }}
    .st-err {{ background: #78350f; color: #fde68a; }}
  </style>
</head>
<body>
  <div class="topbar">
    <h2>Транзитний моніторинг рефрижератора (Варіант 27)</h2>
    <div class="userbar">
      <span class="badge">Користувач: <b>{user}</b></span>
      <span class="badge" id="syncInfo">Оновлення: --</span>
      <button class="btn" id="logoutBtn" type="button">Вийти</button>
    </div>
  </div>
  <p>Вузол: <b>{device_id}</b> | Правило: &gt; 8.0 °C сумарно 300 с (5 хв) | Гістерезис: &lt; 7.0 °C (2x)</p>

  <div class="settings-panel">
    <b>Налаштування панелі:</b>
    <label>
      Часовий пояс:
      <select id="tzSelect">
        <option value="UTC">UTC (як у Wokwi)</option>
        <option value="Europe/Kyiv">Europe/Kyiv (місцевий)</option>
      </select>
    </label>
    <label>
      Інтервал оновлення:
      <select id="intervalSelect">
        <option value="2500">2.5 с</option>
        <option value="5000">5 с</option>
        <option value="10000">10 с</option>
      </select>
    </label>
  </div>

  <div class="grid">
    <div class="card"><div>ОСТАННЯ ТЕМПЕРАТУРА</div><div class="val" id="temp">--</div><div id="obs">--</div></div>
    <div class="card"><div>НАКОПИЧЕНЕ ПОРУШЕННЯ</div><div class="val" id="acc">--</div><div id="streak">--</div></div>
    <div class="card"><div>СТАН РЕЖИМУ</div><div class="val" id="mode">--</div><div id="cmdinfo">--</div></div>
  </div>

  <div class="section-head">
    <div>
      <h3>Єдиний корельований журнал подій та логів (синхронно з Wokwi, останні 10)</h3>
      <div class="hint">Хронологія подій ESP32 (observed_at / ack_at), накопичення 300 с, команд і ACK; повна історія у .txt</div>
    </div>
    <div class="btn-group">
      <a class="btn" href="/api/devices/{device_id}/logs.txt?archive_only=1">Архів без останніх 10 (.txt)</a>
      <a class="btn" href="/api/devices/{device_id}/logs.txt">Завантажити весь лог (.txt)</a>
    </div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Час події (ESP32 / Wokwi)</th>
        <th>Етап</th>
        <th>Correlation ID</th>
        <th>Темп. / Накопичення</th>
        <th>LED</th>
        <th>Повідомлення (відповідно до Wokwi)</th>
      </tr>
    </thead>
    <tbody id="auditLogs"></tbody>
  </table>

  <h3>Журнал команд та ACK (останні 10)</h3>
  <table><thead><tr><th>Command ID</th><th>Дія</th><th>Статус</th><th>LED ACK</th><th>Видано</th><th>Дедлайн</th><th>ACK</th></tr></thead><tbody id="cmds"></tbody></table>

  <h3>Останні значення температури (останні 10)</h3>
  <table><thead><tr><th>Час виміру</th><th>Температура (°C)</th><th>HW LED</th><th>Джерело</th><th>Event ID</th></tr></thead><tbody id="temps"></tbody></table>

  <script>
    const tzSelect = document.getElementById('tzSelect');
    const intervalSelect = document.getElementById('intervalSelect');
    tzSelect.value = localStorage.getItem('transit_tz') || 'UTC';
    intervalSelect.value = localStorage.getItem('transit_poll_ms') || '2500';

    function formatTs(isoStr) {{
      if (!isoStr) return '-';
      if (tzSelect.value === 'UTC') return isoStr;
      const d = new Date(isoStr);
      if (Number.isNaN(d.getTime())) return isoStr;
      return d.toLocaleString('uk-UA', {{ timeZone: 'Europe/Kyiv', hour12: false }}) + ' (Kyiv)';
    }}

    function normalizeStage(stage) {{
      const map = {{
        'TELEMETRY_ACCUM': 'TELEMETRY SENT',
        'TELEMETRY_ALARM_ACTIVE': 'TELEMETRY SENT',
        'ALARM_TRIGGERED': 'TELEMETRY SENT',
        'RECOVERY_TRIGGERED': 'TELEMETRY SENT',
        'COMMAND_SENT': 'COMMAND SENT',
        'COMMAND_RECONCILE': 'COMMAND SENT',
        'ESP32_ACK_APPLIED': 'CMD APPLIED / ACK SENT',
        'ESP32_ACK_EXPIRED': 'CMD EXPIRED / ACK SENT',
        'ESP32_ACK_MISMATCH': 'CMD REJECTED',
        'ACK_REJECTED': 'CMD REJECTED',
        'COMMAND_TIMEOUT': 'TIMEOUT'
      }};
      return map[stage] || stage;
    }}

    function stageBadgeClass(stage, details) {{
      if ((details && details.includes('ALARM TRIGGERED')) || stage.includes('ALARM')) return 'st-pill st-alarm';
      if (stage.includes('COMMAND')) return 'st-pill st-cmd';
      if (stage.includes('CMD APPLIED') || stage.includes('ACK SENT')) return 'st-pill st-ack';
      if (stage.includes('REJECTED') || stage.includes('TIMEOUT') || stage.includes('EXPIRED')) return 'st-pill st-err';
      return 'st-pill';
    }}

    let timerId = null;
    async function refresh() {{
      const [latestRes, stateRes, eventsRes, cmdsRes, logsRes] = await Promise.all([
        fetch('/api/devices/{device_id}/latest'),
        fetch('/api/devices/{device_id}/state'),
        fetch('/api/devices/{device_id}/events?limit=10'),
        fetch('/api/devices/{device_id}/commands?limit=10'),
        fetch('/api/devices/{device_id}/logs?limit=10')
      ]);
      if (latestRes.status === 401 || stateRes.status === 401) {{
        window.location.reload();
        return;
      }}
      const [latest, state, events, cmds, logs] = await Promise.all([
        latestRes.json(), stateRes.json(), eventsRes.json(), cmdsRes.json(), logsRes.json()
      ]);

      if (latest.value !== undefined) {{
        document.getElementById('temp').textContent = Number(latest.value).toFixed(2) + ' °C';
        document.getElementById('obs').textContent = 'observed: ' + formatTs(latest.observed_at) + ' | hw_led: ' + latest.led_state;
      }}
      document.getElementById('acc').textContent = Math.round(state.accumulated_violation_s) + ' / ' + state.target_duration_s + ' с';
      document.getElementById('streak').textContent = 'recovery_streak: ' + state.recovery_streak;
      const m = document.getElementById('mode');
      m.textContent = state.alarm_on ? 'ПОРУШЕННЯ (ALARM)' : 'НОРМА';
      m.className = 'val ' + (state.alarm_on ? 'alarm' : 'ok');

      const orderedLogs = Array.isArray(logs) ? logs.slice().reverse() : [];
      document.getElementById('auditLogs').innerHTML = orderedLogs.map(l => {{
        const st = normalizeStage(l.stage);
        const tempPart = l.temp_c !== null && l.temp_c !== undefined ? Number(l.temp_c).toFixed(2) + ' °C' : '-';
        const accPart = l.accumulated_s !== null && l.accumulated_s !== undefined
          ? ` (${{Math.round(l.accumulated_s)}}/${{Math.round(l.target_s || 300)}} с)`
          : '';
        const eventTs = l.observed_at || l.logged_at;
        return `<tr>
          <td class="mono">${{formatTs(eventTs)}}</td>
          <td><span class="${{stageBadgeClass(st, l.details)}}">[${{st}}]</span></td>
          <td class="mono">${{l.correlation_id}}</td>
          <td>${{tempPart}}${{accPart}}</td>
          <td>${{l.led_state === null || l.led_state === undefined ? '-' : l.led_state}}</td>
          <td class="mono">${{l.details}}</td>
        </tr>`;
      }}).join('');

      document.getElementById('cmds').innerHTML = Array.isArray(cmds) ? cmds.map(c =>
        `<tr><td class="mono">${{c.command_id}}</td><td>${{c.action}}</td><td><b>${{c.status}}</b></td><td>${{c.ack_led_state}}</td><td class="mono">${{formatTs(c.issued_at)}}</td><td class="mono">${{formatTs(c.expires_at)}}</td><td class="mono">${{formatTs(c.ack_at)}}</td></tr>`
      ).join('') : '';

      document.getElementById('temps').innerHTML = Array.isArray(events) ? events.map(e =>
        `<tr><td class="mono">${{formatTs(e.observed_at)}}</td><td><b>${{Number(e.value).toFixed(2)}} °C</b></td><td>${{e.led_state ?? '-'}}</td><td>${{e.source ?? '-'}}</td><td class="mono">${{(e.event_id || '').slice(0, 8)}}...</td></tr>`
      ).join('') : '';

      document.getElementById('syncInfo').textContent = 'Оновлено: ' + formatTs(new Date().toISOString());
    }}

    function restartTimer() {{
      if (timerId) clearInterval(timerId);
      const ms = Number(intervalSelect.value) || 2500;
      timerId = setInterval(refresh, ms);
    }}

    tzSelect.addEventListener('change', () => {{
      localStorage.setItem('transit_tz', tzSelect.value);
      refresh();
    }});
    intervalSelect.addEventListener('change', () => {{
      localStorage.setItem('transit_poll_ms', intervalSelect.value);
      restartTimer();
    }});
    document.getElementById('logoutBtn').addEventListener('click', async () => {{
      await fetch('/api/auth/logout', {{ method: 'POST' }});
      window.location.reload();
    }});

    refresh();
    restartTimer();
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