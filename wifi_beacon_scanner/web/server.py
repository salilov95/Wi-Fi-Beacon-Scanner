"""HTTP-сервер локального GUI на stdlib.

Безопасность (важно: приложение управляет Wi-Fi адаптером, а в SSID соседей может быть что угодно):
  * слушаем только 127.0.0.1;
  * каждый API-запрос требует одноразовый токен (заголовок X-Token); токен выдаётся
    только в URL, который мы сами открываем, сразу убирается из адресной строки и хранится
    во вкладке (sessionStorage). Сама страница без токена данных не показывает;
  * проверяем заголовок Host (защита от DNS rebinding) и отклоняем чужой Origin;
  * CSP запрещает inline-скрипты, поэтому даже если SSID попадёт в разметку без экранирования,
    скрипт из него не выполнится.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from ..i18n import get_lang, tr
from .. import applog, report
from ..pdf import PdfError, html_to_pdf
from ..rules import channel_utilization
from ..model import Snapshot
from .state import PREF_THEMES, AppState

log = logging.getLogger(__name__)

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/cap.js": ("cap.js", "text/javascript; charset=utf-8"),
    "/eap.js": ("eap.js", "text/javascript; charset=utf-8"),
    "/doc.js": ("doc.js", "text/javascript; charset=utf-8"),
    "/lab.js": ("lab.js", "text/javascript; charset=utf-8"),
    "/measurement.js": ("measurement.js", "text/javascript; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
MAX_BODY = 12 * 1024 * 1024     # план этажа до 8 МБ в base64
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Lifeline:
    """Понимает, что окно закрыто и программе пора выйти. В установленной версии консоли нет,
    поэтому без этого процесс оставался бы висеть в фоне после закрытия окна.

    Главный признак - процесс окна Edge: программа запускает своё окно с отдельным профилем, и пока этот
    процесс жив, окно открыто, даже если оно свёрнуто и Edge усыпил страницу (тогда опроса нет совсем).
    Тишину в таком случае не считаем закрытием: именно так программа раньше «падала» при сворачивании.

    Если процесса нет (Edge не найден, открылся браузер по умолчанию, или окно ушло в уже запущенный Edge):
    страница при закрытии шлёт /api/bye; если за bye_grace_s нет новых запросов (перезагрузка их пришлёт),
    выходим. Запасные пути: окно молчит idle_s или так и не открылось за first_s.
    """

    def __init__(self, idle_s: float = 3600, first_s: float = 300, bye_grace_s: float = 5,
                 relaunch_grace_s: float = 4, clock=time.monotonic) -> None:
        self.idle_s, self.first_s, self.bye_grace_s, self.clock = idle_s, first_s, bye_grace_s, clock
        self._lock = threading.Lock()
        self.started = clock()
        self.last: Optional[float] = None
        self.bye_at: Optional[float] = None
        self.window = None          # subprocess.Popen окна Edge, если оно наше
        self.window_gone_at: Optional[float] = None
        self.relaunch_grace_s = relaunch_grace_s

    def touch(self) -> None:
        with self._lock:
            first = self.last is None
            self.last = self.clock()
        if first:
            log.info("окно подключилось")

    def bye(self) -> None:
        with self._lock:
            self.bye_at = self.clock()

    def attach_window(self, proc) -> None:
        self.window = proc
        self.window_gone_at = None

    def _bye_expired(self, now: float, last: Optional[float], bye_at: Optional[float]) -> bool:
        return bye_at is not None and (last is None or last <= bye_at) and now - bye_at >= self.bye_grace_s

    def should_exit(self) -> Optional[str]:
        now = self.clock()
        with self._lock:
            last, bye_at = self.last, self.bye_at
        w = self.window
        if w is not None:
            if w.poll() is None:
                # окно живо; выходим только если его явно закрыли (bye при видимой странице),
                # а Edge остался работать в фоне
                return "окно закрыто" if self._bye_expired(now, last, bye_at) else None   # no-i18n: только для журнала
            if self.window_gone_at is None:
                self.window_gone_at = now
                log.info("процесс окна Edge завершился (код %s)", w.poll())
            if last is not None and last - self.window_gone_at >= 1.5:
                # страница продолжает опрашивать программу: Edge перезапустил себя (бывает при первом
                # запуске с новым профилем) или отдал окно уже запущенному экземпляру - окно живо
                log.info("окно живо после завершения процесса Edge: дальше следим по запросам страницы")
                self.window = None
            elif now - self.window_gone_at < self.relaunch_grace_s:
                return None
            elif last is not None or now - self.started > 10:
                return "окно Edge закрыто"   # no-i18n: только для журнала
            else:
                self.window = None      # Edge сразу отдал окно уже запущенному экземпляру: следим по запросам
        if self._bye_expired(now, last, bye_at):
            return "окно закрыто"   # no-i18n: только для журнала
        if last is None:
            return "окно так и не открылось" if now - self.started >= self.first_s else None   # no-i18n: только для журнала
        if now - last >= self.idle_s:
            return "окно не отвечает %d мин" % (self.idle_s // 60)   # no-i18n: только для журнала
        return None


class WifiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr: Tuple[str, int], state: AppState, token: str) -> None:
        super().__init__(addr, Handler)
        self.state = state
        self.token = token
        self.lifeline = Lifeline()
        self.clientlog_window, self.clientlog_count = 0.0, 0

    @property
    def port(self) -> int:
        return self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    server: WifiServer  # type: ignore[assignment]
    server_version = "wifi_beacon_scanner"

    def log_message(self, fmt: str, *args: Any) -> None:  # тише в консоли
        pass

    # ---------- вспомогательное ----------
    def _send(self, code: int, body: bytes, ctype: str, extra: Optional[dict] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: Any) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        port = self.server.port
        if host not in ("127.0.0.1:%d" % port, "localhost:%d" % port):
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in ("http://127.0.0.1:%d" % port, "http://localhost:%d" % port)

    def _token_ok(self, query_token: Optional[str] = None) -> bool:
        t = self.headers.get("X-Token") or query_token or ""
        return secrets.compare_digest(t, self.server.token)

    def _clientlog(self) -> None:
        """Ошибки и предупреждения страницы. Ограничения: 4 КБ на запрос, 60 записей в минуту."""
        srv = self.server
        now = time.monotonic()
        if now - srv.clientlog_window >= 60:
            srv.clientlog_window, srv.clientlog_count = now, 0
        srv.clientlog_count += 1
        try:
            body = self._body_json()
        except ValueError:
            body = {}
        if srv.clientlog_count <= 60 and isinstance(body, dict):
            level = logging.ERROR if body.get("level") == "error" else logging.WARNING
            msg = str(body.get("msg", ""))[:4000].replace("\r", " ").replace("\n", " | ")
            logging.getLogger("wifi_beacon_scanner.page").log(level, "%s", msg)
        self._json(200, {"ok": True})

    def _open_target(self, target: str) -> None:
        """Открывает на компьютере то, что нельзя открыть из страницы: параметры Windows или папку журнала."""
        if target == "location-settings":
            uri = "ms-settings:privacy-location"
        elif target == "logs":
            uri = applog.log_dir()
        else:
            return self._json(400, {"error": tr("неизвестная цель")})
        if sys.platform != "win32":
            return self._json(200, {"ok": False, "path": uri})
        try:
            os.startfile(uri)       # type: ignore[attr-defined]
        except OSError as e:
            return self._json(500, {"error": tr("не удалось открыть %s: %s") % (uri, e)})
        return self._json(200, {"ok": True, "path": uri})

    def _body_json(self) -> Any:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError(tr("слишком большое тело запроса"))
        raw = self.rfile.read(n) if n else b""
        return json.loads(raw.decode("utf-8")) if raw else {}

    # ---------- маршруты ----------
    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        u = urlparse(self.path)
        if u.path in STATIC_FILES:
            # Оболочка страницы секретов не содержит и отдаётся без токена: иначе перезагрузка
            # (Ctrl+R) ломала бы приложение, ведь токен из адресной строки уже убран.
            # Все данные и действия идут через /api/* и требуют токен.
            name, ctype = STATIC_FILES[u.path]
            with open(os.path.join(STATIC_DIR, name), "rb") as f:
                data = f.read()
            if u.path == "/":
                # Тему подставляем сразу в разметку, чтобы окно не мигало светлым при запуске.
                # Значения берутся из белого списка (sanitize_prefs), произвольный текст сюда не попадёт.
                pr = self.server.state.prefs
                attrs = ""
                if pr.get("theme") in PREF_THEMES - {"auto"}:
                    attrs += ' data-theme="%s"' % pr["theme"]
                if pr.get("density") in ("normal", "compact"):
                    attrs += ' data-density="%s"' % pr["density"]
                # язык - тоже сразу: страница переводит себя до первой отрисовки (i18n.js)
                data = data.replace(b'<html lang="ru">', ('<html lang="%s"%s>' % (get_lang(), attrs)).encode("ascii"), 1)
            return self._send(200, data, ctype)
        if not self._token_ok():
            return self._json(403, {"error": "bad token"})
        self.server.lifeline.touch()
        st = self.server.state
        if u.path == "/api/state":
            return self._json(200, st.to_dict())
        if u.path == "/api/winlog":
            try:
                hours = max(1.0, min(24 * 14.0, float(parse_qs(u.query).get("hours", ["24"])[0])))
            except ValueError:
                hours = 24.0
            try:
                events = st.backend.read_winlog(hours)
            except (OSError, NotImplementedError) as e:
                return self._json(200, {"events": [], "error": str(e)})
            except Exception as e:  # noqa: BLE001
                log.exception("чтение журнала Windows")
                return self._json(200, {"events": [], "error": "%s: %s" % (type(e).__name__, e)})
            return self._json(200, {"events": events, "error": "", "hours": hours})
        if u.path == "/api/prefs":
            return self._json(200, dict(st.prefs, lang=get_lang()))
        if u.path == "/api/about":
            return self._json(200, about(st))
        if u.path == "/api/update":
            from .. import __version__, update
            return self._json(200, update.check(__version__))
        if u.path == "/api/survey/plan":
            with st.lock:
                mime, data = st.survey.plan_mime, st.survey.plan
            if not data:
                return self._json(404, {"error": tr("план не загружен")})
            return self._send(200, data, mime)
        if u.path == "/api/survey/points":
            with st.lock:
                return self._json(200, st.survey.points_dict())
        if u.path == "/api/survey/project":
            with st.lock:
                if not st.survey.has_plan:
                    return self._json(409, {"error": tr("нечего сохранять: план не загружен")})
                data = json.dumps(st.survey.to_project(), ensure_ascii=False).encode("utf-8")
            return self._send(200, data, "application/json",
                              {"Content-Disposition": 'attachment; filename="wifi-survey.json"'})
        if u.path.startswith("/api/export/"):
            return self._export(u.path.rsplit("/", 1)[1])
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._json(403, {"error": "bad host"})
        if not self._token_ok():
            return self._json(403, {"error": "bad token"})
        st = self.server.state
        path = urlparse(self.path).path
        if path == "/api/clientlog":           # ошибки страницы - в журнал программы
            return self._clientlog()
        if path == "/api/bye":                 # окно закрывается (или перезагружается)
            self.server.lifeline.bye()
            return self._json(200, {"ok": True})
        self.server.lifeline.touch()
        try:
            body = self._body_json()
            if path == "/api/scan":
                idx = int(body.get("interface", 0))
                wait = max(1.0, min(30.0, float(body.get("wait", 5.0))))
                ok = st.start_scan(idx, wait)
                return self._json(202 if ok else 409, {"started": ok})
            if path == "/api/config":
                focus = body.get("focus")
                if focus is not None and not (isinstance(focus, list) and all(isinstance(x, str) for x in focus)):
                    return self._json(400, {"error": tr("focus должен быть списком строк")})
                st.set_config(focus, body.get("weak_rssi"))
                return self._json(200, {"ok": True})
            if path == "/api/load":
                st.load_snapshot(Snapshot.from_json(json.dumps(body)))
                return self._json(200, {"ok": True})
            if path.startswith("/api/export/"):
                return self._export(path.rsplit("/", 1)[1], str(body.get("scope", "all")), body.get("bssids"))
            if path == "/api/prefs":
                return self._json(200, st.set_prefs(body))
            if path == "/api/survey/plan":
                with st.lock:
                    st.survey.set_plan(str(body.get("mime", "")), str(body.get("data", "")), body.get("name"))
                return self._json(200, st.survey.summary())
            if path == "/api/survey/point":
                return self._json(200, st.survey_point(body.get("x"), body.get("y")))
            if path == "/api/survey/delete":
                with st.lock:
                    ok = st.survey.delete(body.get("id"))
                return self._json(200 if ok else 404, {"ok": ok})
            if path == "/api/survey/clear":
                with st.lock:
                    st.survey.clear_points()
                return self._json(200, {"ok": True})
            if path == "/api/survey/project":
                with st.lock:
                    st.survey.load_project(body)
                return self._json(200, st.survey.summary())
            if path == "/api/conn/clear":
                st.clear_journal()
                return self._json(200, {"ok": True})
            if path == "/api/baseline":
                if body.get("clear"):
                    st.set_baseline(None)
                elif body.get("current"):
                    if not st.set_baseline_current():
                        return self._json(409, {"error": tr("ещё нет данных: сначала выполни скан")})
                else:
                    st.set_baseline(Snapshot.from_json(json.dumps(body)))
                return self._json(200, {"ok": True})
            if path == "/api/open":
                return self._open_target(str(body.get("target", "")))
            if path == "/api/quit":
                self._json(200, {"ok": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return None
        except ValueError as e:              # наши проверки: текст уже понятен человеку
            return self._json(400, {"error": str(e)})
        except (KeyError, TypeError, AttributeError) as e:
            return self._json(400, {"error": tr("неверный запрос (%s: %s)") % (type(e).__name__, e)})
        except Exception as e:  # noqa: BLE001 - окно должно получить ответ, а не оборванное соединение
            log.exception("ошибка обработки %s", path)
            return self._json(500, {"error": tr("внутренняя ошибка (%s: %s), подробности в журнале программы") % (type(e).__name__, e)})
        return self._json(404, {"error": "not found"})

    def _export(self, fmt: str, scope: str = "all", bssids: Optional[List[str]] = None) -> None:
        st = self.server.state
        if fmt == "sessions":
            with st.lock:
                ss = st.conn.sessions.to_dict(max_sessions=100000)["sessions"]
            return self._send(200, report.render_sessions_csv(ss).encode("utf-8-sig"), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="wifi-sessions.csv"'})
        if fmt == "journal":            # журнал подключения от выбора сетей не зависит
            with st.lock:
                events = st.conn.to_dict(max_samples=0, max_events=100000)["events"]
            return self._send(200, report.render_journal_csv(events).encode("utf-8-sig"), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="wifi-journal.csv"'})
        if fmt not in ("html", "csv", "json", "history", "xlsx", "pdf"):
            return self._json(404, {"error": tr("неизвестный формат")})
        try:
            view = st.export_view(scope, bssids)
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        if view is None:
            return self._json(409, {"error": tr("ещё нет данных: сначала выполни скан")})
        snap, findings, focus, hist, note = view
        suffix = {"all": "", "focus": "-my", "list": "-filtered"}.get(scope, "")
        extra = {}
        if fmt in ("html", "pdf", "xlsx"):
            # загрузка каналов - по выбранным сетям; журнал и обход - целиком (они про ноутбук и маршрут)
            with st.lock:
                extra = {"util": channel_utilization(snap.bss),
                         "journal": dict(st.conn.to_dict(max_samples=0, max_events=100000),
                                         sessions=st.conn.sessions.to_dict(max_sessions=100000)["sessions"]),
                         "survey": [dict(p) for p in st.survey.points]}
        if fmt == "html":
            data, ctype, fname = (report.render_html(snap, findings, focus, note, **extra).encode("utf-8"),
                                  "text/html; charset=utf-8", "wifi-report%s.html" % suffix)
        elif fmt == "pdf":
            try:
                data = html_to_pdf(report.render_html(snap, findings, focus, note, **extra))
            except PdfError as e:
                return self._json(500, {"error": str(e), "fallback": "html"})
            except Exception as e:  # noqa: BLE001
                log.exception("печать PDF")
                return self._json(500, {"error": tr("PDF не получился (%s: %s)") % (type(e).__name__, e), "fallback": "html"})
            ctype, fname = "application/pdf", "wifi-report%s.pdf" % suffix
        elif fmt == "xlsx":
            data = report.build_xlsx_report(snap, findings, focus, note, history=hist, **extra)
            ctype, fname = ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                            "wifi-report%s.xlsx" % suffix)
        elif fmt == "csv":
            data, ctype, fname = report.render_csv(snap.bss).encode("utf-8-sig"), "text/csv; charset=utf-8", "wifi-bss%s.csv" % suffix
        elif fmt == "json":
            data, ctype, fname = snap.to_json().encode("utf-8"), "application/json", "wifi-snapshot%s.json" % suffix
        else:
            if not hist:
                return self._json(409, {"error": tr("истории ещё нет: сделай хотя бы два скана")})
            names = {x.bssid: (x.ssid_display, x.band, x.channel) for x in snap.bss}
            data, ctype, fname = (report.render_history_csv(hist, names).encode("utf-8-sig"),
                                  "text/csv; charset=utf-8", "wifi-history%s.csv" % suffix)
        self._send(200, data, ctype, {"Content-Disposition": 'attachment; filename="%s"' % fname})


# ---------- запуск ----------
def make_server(state: AppState, port: int = 0) -> WifiServer:
    return WifiServer(("127.0.0.1", port), state, secrets.token_urlsafe(24))


def app_url(server: WifiServer) -> str:
    return "http://127.0.0.1:%d/?t=%s" % (server.port, server.token)


def about(st: AppState) -> dict:
    """Окно «О программе»: что запущено и где искать журнал."""
    import platform
    from .. import __version__
    return {"version": __version__, "backend": st.backend.name, "lang": get_lang(), "python": platform.python_version(),
            "os": "%s %s" % (platform.system(), platform.version()), "exe": sys.executable,
            "frozen": bool(getattr(sys, "frozen", False)), "log": applog.log_path() or "", "log_dir": applog.log_dir(),
            "prefs": st.prefs_path or "", "repo": "https://github.com/salilov95/Wi-Fi-Beacon-Scanner"}


def _find_edge() -> Optional[str]:
    p = shutil.which("msedge")
    if p:
        return p
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if base:
            cand = os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")
            if os.path.isfile(cand):
                return cand
    return None


def app_profile_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "WiFiBeaconScanner", "edge-profile")


def window_command(edge: str, url: str, profile: str) -> List[str]:
    """Отдельный профиль Edge: окно - собственный процесс (по нему видно, что окно закрыли), и Edge
    не отдаёт его уже открытому браузеру пользователя с его настройками усыпления вкладок.
    Флаги ниже - стандартные флаги Chromium против фонового замедления свёрнутых окон."""
    return [edge, "--app=" + url, "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check",
            "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows", "--window-size=1440,900"]


def open_window(url: str):
    """Edge в режиме --app даёт окно без адресной строки; иначе обычный браузер по умолчанию.
    Возвращает процесс окна Edge или None."""
    if sys.platform == "win32":
        edge = _find_edge()
        if edge:
            profile = app_profile_dir()
            try:
                os.makedirs(profile, exist_ok=True)
                proc = subprocess.Popen(window_command(edge, url, profile))
                log.info("окно Edge запущено: pid %d, %s", proc.pid, edge)
                return proc
            except OSError as e:
                log.warning("не удалось открыть окно Edge со своим профилем: %s", e)
                subprocess.Popen([edge, "--app=" + url])
                return None
    webbrowser.open(url)
    return None


def _watchdog(server: WifiServer, stop: threading.Event) -> None:
    while not stop.wait(1.0):
        why = server.lifeline.should_exit()
        if why:
            log.info("завершение: %s", why)
            server.shutdown()
            return


def serve(state: AppState, port: int = 0, open_browser: bool = True, exit_when_closed: Optional[bool] = None) -> None:
    """exit_when_closed: выйти, когда окно закрыто. По умолчанию включено, если окно открываем мы сами."""
    server = make_server(state, port)
    state.refresh_interfaces()
    state.start_monitors()
    url = app_url(server)
    print("Интерфейс: %s" % url)
    log.info("сервер слушает 127.0.0.1:%d, журнал: %s", server.port, applog.log_path() or "только консоль")
    print("Остановить: кнопка «Выход» в окне или Ctrl+C")
    stop = threading.Event()
    if open_browser if exit_when_closed is None else exit_when_closed:
        threading.Thread(target=_watchdog, args=(server, stop), name="watchdog", daemon=True).start()
    if open_browser:
        server.lifeline.attach_window(open_window(url))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        state.stop_monitors()
        server.server_close()
        w = server.lifeline.window
        if w is not None and w.poll() is None:       # «Выход» в окне: закрываем и само окно
            try:
                w.terminate()
            except OSError:
                pass
