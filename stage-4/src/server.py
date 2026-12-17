"""HTTP server for the Exposure service.

ThreadingHTTPServer on 0.0.0.0:PORT. The per-request timeout (1 s, 10 s for
``/_test/reset`` and ``/_test/import``) is enforced by the SQLite
``busy_timeout`` of the statement-level connection: a statement blocked on
the writer lock raises after the deadline and the request answers 504. The
writer is always a single serialized transaction per request, so a writer
only blocks while another request is in its (short) transaction.
"""

import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.api import Api, ROLE_TEAM  # noqa: E402
from exposure.state import (  # noqa: E402
    ValidationError,
    NotFound,
    Conflict,
    check_id,
    check_package_name,
    check_ecosystem,
    parse_version,
    parse_ranges,
    get_int,
    as_int,
    strict_obj,
    windows_from,
    parse_requires,
)
from exposure.store import Store  # noqa: E402
from exposure.dashboard import DASHBOARD_HTML  # noqa: E402

TIMEOUT_DEFAULT_MS = 1000
TIMEOUT_SLOW_MS = 10000
SLOW_PATHS = {"/_test/reset", "/_test/import"}


class App:
    def __init__(self, store):
        self.store = store
        self.api = Api(store)


class _ApiErr(Exception):
    def __init__(self, status, code, message=None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message or code


# ---------------------------------------------------------------------------
# Body validation (spec §4: wrong type, out-of-range, or an unexpected field
# is 422; the first failure is the response).
# ---------------------------------------------------------------------------

def _v_day_only(body):
    strict_obj(body, {"day"})
    get_int(body, "day", 0, required=True)


def _v_exploited(body):
    strict_obj(body, {"day", "since"})
    get_int(body, "day", 0, required=True)
    if "since" in body:
        get_int(body, "since", 0, required=True)
        if body["since"] > body["day"]:
            raise ValidationError("since must be at most day")


def _v_amendments(body):
    strict_obj(body, {"day", "ranges", "severity"})
    get_int(body, "day", 0, required=True)
    if "ranges" not in body and "severity" not in body:
        raise ValidationError(
            "at least one of ranges and severity is required")
    if "ranges" in body:
        if not isinstance(body["ranges"], list) or not (
                1 <= len(body["ranges"]) <= 10):
            raise ValidationError("ranges must hold 1 to 10 ranges")
    if "severity" in body:
        get_int(body, "severity", 0, 100, required=True)


def _v_acceptances(body):
    strict_obj(body, {"deployment_id", "advisory_id", "until", "day"})
    for f in ("deployment_id", "advisory_id", "until", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    check_id(body["deployment_id"], "deployment_id")
    check_id(body["advisory_id"], "advisory_id")
    get_int(body, "until", 0, required=True)
    get_int(body, "day", 0, required=True)
    if body["until"] < body["day"]:
        raise ValidationError("until must be at least day")


def _v_releases(body):
    strict_obj(body, {"ecosystem", "package", "version", "day", "requires"})
    for f in ("package", "version", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    eco = check_ecosystem(body.get("ecosystem"))
    check_package_name(body["package"])
    parse_version(eco, body["version"])
    get_int(body, "day", 0, required=True)
    if "requires" in body:
        parse_requires(body["requires"], eco, body["package"])


def _v_advisories(body):
    strict_obj(body, {"advisory_id", "ecosystem", "package", "ranges",
                      "severity", "likelihood", "day"})
    for f in ("advisory_id", "package", "ranges", "severity",
              "likelihood", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    eco = check_ecosystem(body.get("ecosystem"))
    check_id(body["advisory_id"], "advisory_id")
    check_package_name(body["package"])
    parse_ranges(body["ranges"], eco)
    get_int(body, "severity", 0, 100, required=True)
    get_int(body, "likelihood", 0, 1000, required=True)
    get_int(body, "day", 0, required=True)


def _v_scans(body):
    strict_obj(body, {"day", "packages"})
    for f in ("day", "packages"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    get_int(body, "day", 0, required=True)
    pkgs = body["packages"]
    if not isinstance(pkgs, list):
        raise ValidationError("packages must be a list")
    seen = set()
    for p in pkgs:
        if not isinstance(p, dict) or set(p.keys()) not in (
                {"package", "version"}, {"ecosystem", "package", "version"}):
            raise ValidationError("invalid package entry")
        eco = check_ecosystem(p.get("ecosystem"))
        check_package_name(p["package"])
        parse_version(eco, p["version"])
        if (eco, p["package"]) in seen:
            raise ValidationError("duplicate package")
        seen.add((eco, p["package"]))


def _v_yanks(body):
    strict_obj(body, {"ecosystem", "package", "version", "day"})
    for f in ("package", "version", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    eco = check_ecosystem(body.get("ecosystem"))
    check_package_name(body["package"])
    parse_version(eco, body["version"])
    get_int(body, "day", 0, required=True)


def _v_freezes(body):
    strict_obj(body, {"deployment_id", "from", "until", "day"})
    for f in ("deployment_id", "from", "until", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    check_id(body["deployment_id"], "deployment_id")
    get_int(body, "from", 0, required=True)
    get_int(body, "until", 0, required=True)
    get_int(body, "day", 0, required=True)


def _v_changes(body):
    strict_obj(body, {"day", "criticality", "windows"})
    if "day" not in body:
        raise ValidationError("missing field: day")
    get_int(body, "day", 0, required=True)
    if "criticality" not in body and "windows" not in body:
        raise ValidationError("at least one of criticality and windows is required")
    if "criticality" in body:
        get_int(body, "criticality", 1, 5)
    if "windows" in body:
        windows_from(body["windows"])


def _v_tokens(body):
    strict_obj(body, {"team_id", "token", "day", "role", "feed", "scanner"})
    for f in ("team_id", "token", "day"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    check_id(body["team_id"], "team_id")
    if not isinstance(body["token"], str) or not body["token"]:
        raise ValidationError("token must be a non-empty string")
    get_int(body, "day", 0, required=True)
    named = [k for k in ("role", "feed", "scanner") if k in body]
    if len(named) != 1:
        raise ValidationError("body must name exactly one of role, feed, scanner")
    if named[0] == "role":
        if body["role"] not in ("feed", "scanner", "team"):
            raise ValidationError("invalid role")


def _v_plans(body):
    strict_obj(body, {"day", "slots"})
    for f in ("day", "slots"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    get_int(body, "day", 0, required=True)
    get_int(body, "slots", 0, 1000, required=True)


def _validate_reset_body(body):
    if not isinstance(body, dict):
        raise ValidationError("body must be a JSON object")
    strict_obj(body, {"teams", "deployments", "feed_token",
                      "scanner_token", "ops_token"})
    for f in ("teams", "deployments", "feed_token", "scanner_token", "ops_token"):
        if f not in body:
            raise ValidationError("missing field: %s" % f)
    teams = body["teams"]
    if not isinstance(teams, list):
        raise ValidationError("teams must be a list")
    seen = set()
    for t in teams:
        if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
            raise ValidationError("invalid team")
        check_id(t["team_id"], "team_id")
        if not isinstance(t["token"], str) or not t["token"]:
            raise ValidationError("token must be a non-empty string")
        if t["team_id"] in seen:
            raise ValidationError("duplicate team_id")
        seen.add(t["team_id"])
    deployments = body["deployments"]
    if not isinstance(deployments, list):
        raise ValidationError("deployments must be a list")
    seen_dep = set()
    for d in deployments:
        if not isinstance(d, dict) or set(d.keys()) != {
            "deployment_id", "team_id", "criticality", "windows"
        }:
            raise ValidationError("invalid deployment")
        check_id(d["deployment_id"], "deployment_id")
        check_id(d["team_id"], "team_id")
        if d["team_id"] not in seen:
            raise ValidationError("unknown team_id")
        as_int(d["criticality"], "criticality", 1, 5)
        windows_from(d["windows"])
        if d["deployment_id"] in seen_dep:
            raise ValidationError("duplicate deployment_id")
        seen_dep.add(d["deployment_id"])
    for f in ("feed_token", "scanner_token", "ops_token"):
        if not isinstance(body[f], str) or not body[f]:
            raise ValidationError("%s must be a non-empty string" % f)
    all_tokens = [t["token"] for t in teams] + [
        body["feed_token"], body["scanner_token"], body["ops_token"]
    ]
    if len(set(all_tokens)) != len(all_tokens):
        raise ValidationError("tokens must be unique")
    return body


def _validate_state_body(req):
    """Body + Idempotency-Key for a state-changing request."""
    raw = req.raw_body
    try:
        body = json.loads(raw) if raw else None
    except Exception:
        raise ValidationError("body must be a JSON object")
    if not isinstance(body, dict):
        raise ValidationError("body must be a JSON object")
    req.body = body
    clean = req.path.split("?")[0]
    if clean == "/releases":
        _v_releases(body)
    elif clean == "/advisories":
        _v_advisories(body)
    elif clean.startswith("/advisories/") and clean.endswith("/exploited"):
        _v_exploited(body)
    elif clean.startswith("/advisories/") and clean.endswith("/amendments"):
        _v_amendments(body)
    elif clean.startswith("/advisories/") and clean.endswith("/withdrawal"):
        _v_day_only(body)
    elif clean == "/acceptances":
        _v_acceptances(body)
    elif clean.startswith("/deployments/") and clean.endswith("/scans"):
        _v_scans(body)
    elif clean.startswith("/deployments/") and clean.endswith("/changes"):
        _v_changes(body)
    elif clean == "/tokens":
        _v_tokens(body)
    elif clean == "/plans":
        _v_plans(body)
    elif clean == "/yanks":
        _v_yanks(body)
    elif clean == "/freezes":
        _v_freezes(body)
    else:
        raise ValidationError("unroutable body")
    if req.idem_key is None or not (1 <= len(req.idem_key) <= 200):
        raise ValidationError("invalid Idempotency-Key")


def _route(method, path):
    if path == "/health":
        return ("health", {}) if method == "GET" else (None, {})
    if path == "/_test/reset":
        return ("reset", {}) if method == "POST" else (None, {})
    if path == "/_test/import":
        return ("import_state", {}) if method == "POST" else (None, {})
    if path == "/_test/export":
        return ("export", {}) if method == "GET" else (None, {})
    if path == "/tokens":
        return ("tokens", {}) if method == "POST" else (None, {})
    if path == "/releases":
        return ("releases", {}) if method == "POST" else (None, {})
    if path == "/advisories":
        return ("advisories", {}) if method == "POST" else (None, {})
    m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
    if m:
        return (("exploited", {"advisory_id": m.group(1)})
                if method == "POST" else (None, {}))
    m = re.fullmatch(r"/advisories/([^/]+)/amendments", path)
    if m:
        return (("amendments", {"advisory_id": m.group(1)})
                if method == "POST" else (None, {}))
    m = re.fullmatch(r"/advisories/([^/]+)/withdrawal", path)
    if m:
        return (("withdrawal", {"advisory_id": m.group(1)})
                if method == "POST" else (None, {}))
    m = re.fullmatch(r"/advisories/([^/]+)", path)
    if m:
        return (("advisory_get", {"advisory_id": m.group(1)})
                if method == "GET" else (None, {}))
    if path == "/acceptances":
        return ("acceptances", {}) if method == "POST" else (None, {})
    m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
    if m:
        return (("scans", {"deployment_id": m.group(1)})
                if method == "POST" else (None, {}))
    m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
    if m:
        return (("changes", {"deployment_id": m.group(1)})
                if method == "POST" else (None, {}))
    m = re.fullmatch(r"/deployments/([^/]+)", path)
    if m:
        return (("deployment_get", {"deployment_id": m.group(1)})
                if method == "GET" else (None, {}))
    if path == "/exposures":
        return ("exposures", {}) if method == "GET" else (None, {})
    if path == "/plans":
        return ("plans", {}) if method == "POST" else (None, {})
    if path == "/summary":
        return ("summary", {}) if method == "GET" else (None, {})
    if path == "/yanks":
        return ("yanks", {}) if method == "POST" else (None, {})
    if path == "/freezes":
        return ("freezes", {}) if method == "POST" else (None, {})
    if path == "/dashboard":
        return ("dashboard", {}) if method == "GET" else (None, {})
    if path == "/_test/fleet":
        return ("fleet", {}) if method == "GET" else (None, {})
    return (None, {})


def _verify_paths(api, conn, req, caller):
    role, team_id = caller
    for field, value in req.path_ids.items():
        if value is None:
            continue
        check_id(value, field)
        if field == "deployment_id":
            row = api.state.deployment(conn, value)
            if row is None:
                raise _ApiErr(404, "not_found")
            if role == ROLE_TEAM and row["team_id"] != team_id:
                raise _ApiErr(404, "not_found")
        elif field == "advisory_id":
            if api.state.advisory(conn, value) is None:
                raise _ApiErr(404, "not_found")


class _Req:
    def __init__(self, path, query, raw_body, path_ids, token, idem_key):
        self.path = path
        self.query = query
        self.raw_body = raw_body
        self.path_ids = path_ids
        self.token = token
        self.idem_key = idem_key
        self.caller = None
        # A body that is not valid JSON is a malformed body (422 at the
        # point the handler validates it), never a 500 here.
        try:
            self.body = json.loads(raw_body) if raw_body else None
        except Exception:
            self.body = None


class ApiHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def app(self):
        return self.server.app

    def _clean(self):
        split = urlsplit(self.path)
        return split.path, parse_qs(split.query)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length <= 0:
            return b""
        if length > 8 * 1024 * 1024:
            return None
        return self.rfile.read(length)

    def _bearer(self):
        auth = self.headers.get("Authorization")
        if auth is None:
            return None
        parts = auth.split(None, 1)
        if len(parts) != 2 or parts[0] != "Bearer":
            return None
        token = parts[1].strip()
        return token or None

    def _send(self, status, body):
        if isinstance(body, dict) and "__html__" in body:
            payload = body["__html__"].encode("utf-8")
            ctype = "text/html; charset=utf-8"
        else:
            payload = b"" if body is None else json.dumps(body).encode("utf-8")
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _error(self, status, code, message=None):
        self._send(status, {"error": {"code": code,
                                      "message": message or code}})

    def _raise(self, e):
        if isinstance(e, _ApiErr):
            self._error(e.status, e.code, e.message)
        elif isinstance(e, ValidationError):
            self._error(422, "validation_failed", e.message)
        elif isinstance(e, NotFound):
            self._error(404, "not_found", e.message)
        elif isinstance(e, Conflict):
            self._error(409, e.code, e.message)

    def _dispatch(self, method):
        path, query = self._clean()
        raw_body = self._read_body()
        if raw_body is None:
            self._error(413, "payload_too_large")
            return

        handler_name, path_ids = _route(method, path)
        if handler_name is None:
            self._error(404, "not_found")
            return

        if handler_name == "health":
            return self._send(200, {"status": "ok"})

        if handler_name == "dashboard":
            # No token required; served by the service itself.
            return self._send(200, {"__html__": DASHBOARD_HTML})

        if path.startswith("/_test/"):
            if handler_name == "fleet":
                token = self._bearer()
                req = _Req(path, query, raw_body, path_ids, token,
                           self.headers.get("Idempotency-Key"))
                return self._dispatch_fleet(req, path, path_ids)
            return self._dispatch_test(handler_name, req=None, path=path,
                                       query=query, raw_body=raw_body,
                                       path_ids=path_ids)

        token = self._bearer()
        if token is None:
            return self._error(401, "unauthenticated")

        req = _Req(path, query, raw_body, path_ids, token,
                   self.headers.get("Idempotency-Key"))

        if handler_name in ("advisory_get", "deployment_get",
                            "exposures", "summary"):
            return self._dispatch_read(handler_name, req, method, path,
                                        path_ids)

        return self._dispatch_write(handler_name, req, method, path, path_ids)

    # -- /_test/* ------------------------------------------------------------
    def _dispatch_test(self, handler_name, req, path, query, raw_body,
                       path_ids):
        try:
            if handler_name == "reset":
                try:
                    body = json.loads(raw_body) if raw_body else None
                except Exception:
                    # A body that is not valid JSON is a malformed body:
                    # 422 validation_failed (spec §4), not 500.
                    raise ValidationError("body must be a JSON object")
                _validate_reset_body(body)
                req = _Req(path, query, raw_body, path_ids, None, None)
                status, body_out = self.app.api.reset(None, req)
                return self._send(status, body_out)
            if handler_name == "import_state":
                req = _Req(path, query, raw_body, path_ids, None, None)
                try:
                    req.body = json.loads(raw_body) if raw_body else None
                except Exception:
                    req.body = None
                if not isinstance(req.body, dict):
                    raise ValidationError("body must be a JSON document")
                status, body_out = self.app.api.import_state(None, req)
                return self._send(status, body_out)
            if handler_name == "export":
                req = _Req(path, query, raw_body, path_ids, None, None)
                conn = self.app.store.reader()
                try:
                    status, body_out = self.app.api.export(conn, req)
                    return self._send(status, body_out)
                finally:
                    conn.close()
        except (ValidationError, NotFound, Conflict) as e:
            return self._raise(e)
        except Exception:
            return self._error(500, "internal_error")
        return self._error(404, "not_found")

    # -- read-only -------------------------------------------------------------
    def _dispatch_read(self, handler_name, req, method, path, path_ids):
        api = self.app.api
        conn = api.store.reader()
        try:
            caller = api.state.caller_for(conn, req.token)
            if caller is None:
                return self._error(401, "unauthenticated")
            if not api._may(caller[0], caller[1], method, path, path_ids):
                return self._error(403, "forbidden")
            _verify_paths(api, conn, req, caller)
            req.caller = caller
            handler = getattr(api, handler_name)
            status, body = handler(conn, req)
            return self._send(status, body)
        except _ApiErr as e:
            return self._raise(e)
        except (ValidationError, NotFound, Conflict) as e:
            return self._raise(e)
        finally:
            conn.close()

    # -- /_test/fleet -------------------------------------------------------------
    def _dispatch_fleet(self, req, path, path_ids):
        api = self.app.api
        conn = api.store.reader()
        try:
            caller = api.state.caller_for(conn, req.token)
            if caller is None:
                return self._error(401, "unauthenticated")
            # /_test/fleet is the dashboard's data source: the full fleet
            # (every deployment + exposure + summary) is an OPS read
            # (stage-1 §5/§9). Only OPS gets 200; team/feed/scanner are 403.
            if caller[0] != "ops":
                return self._error(403, "forbidden")
            req.caller = caller
            handler = getattr(api, "fleet")
            status, body = handler(conn, req)
            return self._send(status, body)
        except _ApiErr as e:
            return self._raise(e)
        except (ValidationError, NotFound, Conflict) as e:
            return self._raise(e)
        finally:
            conn.close()

    # -- state-changing ----------------------------------------------------------
    def _dispatch_write(self, handler_name, req, method, path, path_ids):
        api = self.app.api
        timeout_ms = (TIMEOUT_SLOW_MS if path in SLOW_PATHS
                      else TIMEOUT_DEFAULT_MS)
        box = {}

        def work():
            try:
                with api.store.write(timeout_ms=timeout_ms) as conn:
                    caller = api.state.caller_for(conn, req.token)
                    if caller is None:
                        raise _ApiErr(401, "unauthenticated")
                    if not api._may(caller[0], caller[1], method, path,
                                    path_ids):
                        raise _ApiErr(403, "forbidden")
                    _verify_paths(api, conn, req, caller)
                    _validate_state_body(req)
                    req.caller = caller
                    status, body = api.idem(conn, req)
                    box["result"] = (status, body)
            except _ApiErr:
                raise
            except (ValidationError, NotFound, Conflict):
                raise
            except Exception as e:
                msg = str(e)
                if "timeout" in msg.lower() or "busy" in msg.lower():
                    box["result"] = (
                        504,
                        {"error": {"code": "timeout",
                                   "message": "request timed out"}},
                    )
                else:
                    box["result"] = (500, {"error": {"code": "internal_error",
                                                     "message": "internal_error"}})

        try:
            work()
        except _ApiErr as e:
            self._error(e.status, e.code, e.message)
            return
        except (ValidationError, NotFound, Conflict) as e:
            self._raise(e)
            return
        self._send(*box.get("result", (504, {"error": {"code": "timeout",
                                                       "message": "timeout"}})))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def _excepthook(args):
    import traceback
    sys.stderr.write("UNCAUGHT in thread:\n")
    traceback.print_exception(args.exc_type, args.exc_value, args.exc_traceback)
    sys.stderr.flush()


def main():
    threading.excepthook = _excepthook
    port = int(os.environ.get("PORT", "8080"))
    db_dir = os.environ.get(
        "EXPOSURE_DATA",
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data"))
    os.makedirs(db_dir, exist_ok=True)
    store = Store(os.path.join(db_dir, "exposure.db"))
    app = App(store)

    class _Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = _Server(("0.0.0.0", port), ApiHandler)
    server.app = app

    def checkpoint_loop():
        while True:
            time.sleep(1)
            try:
                if server.request_queue.qsize() == 0:
                    store.checkpoint()
            except Exception:
                pass

    threading.Thread(target=checkpoint_loop, daemon=True).start()
    print("exposure listening on 0.0.0.0:%d" % port, flush=True)
    try:
        server.serve_forever()
    finally:
        store.close()


if __name__ == "__main__":
    main()
