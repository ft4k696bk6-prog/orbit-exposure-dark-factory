"""HTTP handlers for the Exposure service.

``Api`` bundles the storage and state helpers and exposes one method per
endpoint. Every handler returns a plain tuple ``(status, body)`` where body
is a Python object to serialize as JSON (or ``None`` for 204). The server
layer wraps that with the per-request timeout.

Check order (spec §4): token -> what the caller may do -> ids in the path ->
body -> repeated key (§12) -> stale_time (§3) -> state the request needs.
"""

import json

from .state import (
    State,
    ValidationError,
    NotFound,
    Conflict,
    as_int,
    check_id,
    check_package_name,
    check_ecosystem,
    get_int,
    parse_ranges,
    parse_version,
    strict_obj,
    version_newer,
    windows_from,
    ranges_contain,
    parse_requires,
    v_text_for,
    range_inside,
)
from .store import Store
from .dashboard import DASHBOARD_HTML

ROLE_FEED = "feed"
ROLE_SCANNER = "scanner"
ROLE_OPS = "ops"
ROLE_TEAM = "team"


class Api:
    def __init__(self, store):
        self.store = store
        self.state = State(store)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def _err(self, code, message=None):
        """Raise nothing: build an error response tuple (status, body)."""
        return (code, {"error": {"code": code, "message": message or code}})

    def _bearer(self, headers):
        auth = headers.get("authorization")
        if not auth or not auth.startswith("Bearer "):
            return None
        tok = auth[7:]
        if not tok:
            return None
        return tok

    def _may(self, role, team_id, method, path, path_ids):
        if path == "/health" or path.startswith("/_test/"):
            return True
        clean = path.split("?")[0]
        if role == ROLE_OPS:
            # Ops may: ask for plans, change deployments, give new tokens,
            # read every deployment, exposure and advisory, and the summary
            # (spec §5). Ops must NOT publish (feed-only), scan
            # (scanner-only), or yank (feed-only, spec stage-2 line 139).
            if clean == "/releases" or clean == "/advisories" \
                    or clean == "/yanks" \
                    or (clean.startswith("/advisories/")
                        and clean.endswith("/exploited")) \
                    or (clean.startswith("/deployments/")
                        and clean.endswith("/scans")):
                return False
            return True
        if role == ROLE_FEED:
            return clean in ("/releases", "/advisories", "/yanks") or (
                path.startswith("/advisories/") and path.endswith("/exploited")
            ) or (path.startswith("/advisories/")
                  and path.endswith("/amendments")) or (
                path.startswith("/advisories/")
                  and path.endswith("/withdrawal"))
        if role == ROLE_SCANNER:
            return path.startswith("/deployments/") and path.endswith("/scans")
        if role == ROLE_TEAM:
            if method == "GET":
                clean = path.split("?")[0]
                if clean == "/exposures":
                    return True
                if clean.startswith("/deployments/"):
                    rest = clean[len("/deployments/"):]
                    return "/" not in rest
            if method == "POST" and clean == "/freezes":
                return True
            if method == "POST" and clean == "/acceptances":
                return True
            return False
        return False

    def _validate_body(self, method, path, body):
        clean = path.split("?")[0]
        if clean == "/releases":
            self._check_releases(body)
        elif clean == "/advisories":
            self._check_advisories(body)
        elif clean.startswith("/advisories/") and clean.endswith("/exploited"):
            self._check_exploited(body)
        elif clean.startswith("/advisories/") and clean.endswith("/amendments"):
            self._check_amendments(body)
        elif clean.startswith("/advisories/") and clean.endswith("/withdrawal"):
            self._check_only(body, {"day"})
        elif clean == "/acceptances":
            self._check_acceptances(body)
        elif clean.startswith("/deployments/") and clean.endswith("/scans"):
            self._check_scans(body)
        elif clean.startswith("/deployments/") and clean.endswith("/changes"):
            self._check_changes(body)
        elif clean == "/tokens":
            self._check_tokens(body)
        elif clean == "/plans":
            self._check_plans(body)
        elif clean == "/yanks":
            self._check_yanks(body)
        elif clean == "/freezes":
            self._check_freezes(body)

    def _check_only(self, body, fields):
        strict_obj(body, fields)
        get_int(body, "day", 0, required=True)

    def _check_exploited(self, body):
        strict_obj(body, {"day", "since"})
        get_int(body, "day", 0, required=True)
        if "since" in body:
            get_int(body, "since", 0, required=True)
            if body["since"] > body["day"]:
                raise ValidationError("since must be at most day")

    def _check_amendments(self, body):
        strict_obj(body, {"day", "ranges", "severity"})
        get_int(body, "day", 0, required=True)
        if "ranges" not in body and "severity" not in body:
            raise ValidationError("at least one of ranges and severity is required")
        if "ranges" in body:
            # Validate ranges (eco is looked up in the handler).
            if not isinstance(body["ranges"], list) or not (
                    1 <= len(body["ranges"]) <= 10):
                raise ValidationError("ranges must hold 1 to 10 ranges")
            for r in body["ranges"]:
                if not isinstance(r, dict) or set(r.keys()) != {
                        "introduced", "fixed"}:
                    raise ValidationError("invalid range")
        if "severity" in body:
            get_int(body, "severity", 0, 100, required=True)

    def _check_acceptances(self, body):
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

    def _check_releases(self, body):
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

    def _check_advisories(self, body):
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

    def _check_scans(self, body):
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

    def _check_yanks(self, body):
        strict_obj(body, {"ecosystem", "package", "version", "day"})
        for f in ("package", "version", "day"):
            if f not in body:
                raise ValidationError("missing field: %s" % f)
        eco = check_ecosystem(body.get("ecosystem"))
        check_package_name(body["package"])
        parse_version(eco, body["version"])
        get_int(body, "day", 0, required=True)

    def _check_freezes(self, body):
        strict_obj(body, {"deployment_id", "from", "until", "day"})
        for f in ("deployment_id", "from", "until", "day"):
            if f not in body:
                raise ValidationError("missing field: %s" % f)
        check_id(body["deployment_id"], "deployment_id")
        get_int(body, "from", 0, required=True)
        get_int(body, "until", 0, required=True)
        get_int(body, "day", 0, required=True)

    def _check_changes(self, body):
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

    def _check_tokens(self, body):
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
            if body["role"] not in (ROLE_FEED, ROLE_SCANNER, ROLE_TEAM):
                raise ValidationError("invalid role")

    def _check_plans(self, body):
        strict_obj(body, {"day", "slots"})
        for f in ("day", "slots"):
            if f not in body:
                raise ValidationError("missing field: %s" % f)
        get_int(body, "day", 0, required=True)
        get_int(body, "slots", 0, 1000, required=True)

    def _idem_scope(self, role, team_id):
        if role == ROLE_TEAM:
            return "team:" + team_id
        return role

    # ------------------------------------------------------------------
    # GET /health
    # ------------------------------------------------------------------
    def health(self, _conn, _req):
        return 200, {"status": "ok"}

    # ------------------------------------------------------------------
    # Idempotency-aware dispatch (spec §12). Called by the server for the
    # seven state-changing POSTs; wraps the plain handler so a repeated
    # key+body replays the first response and a reuse with a different
    # body/path is 409. The idem row and the handler's writes are in the
    # same transaction, so they commit or roll back together.
    # ------------------------------------------------------------------
    def idem(self, conn, req):
        handler_name = self._handler_name(req)
        handler = getattr(self, handler_name)
        return self._run_idem(conn, req, handler)

    def _handler_name(self, req):
        clean = req.path.split("?")[0]
        if clean == "/releases":
            return "releases"
        if clean == "/advisories":
            return "advisories"
        if clean.startswith("/advisories/") and clean.endswith("/exploited"):
            return "exploited"
        if clean.startswith("/advisories/") and clean.endswith("/amendments"):
            return "amendments"
        if clean.startswith("/advisories/") and clean.endswith("/withdrawal"):
            return "withdrawal"
        if clean == "/acceptances":
            return "acceptances"
        if clean.startswith("/deployments/") and clean.endswith("/scans"):
            return "scans"
        if clean.startswith("/deployments/") and clean.endswith("/changes"):
            return "changes"
        if clean == "/tokens":
            return "tokens"
        if clean == "/plans":
            return "plans"
        if clean == "/yanks":
            return "yanks"
        if clean == "/freezes":
            return "freezes"
        raise NotFound("no handler")

    # ------------------------------------------------------------------
    # POST /_test/reset
    # ------------------------------------------------------------------
    def reset(self, _conn, req):
        body = req.body
        with self.store.write(timeout_ms=10000) as conn:
            self.state.wipe(conn)
            for t in body["teams"]:
                conn.execute(
                    "INSERT INTO teams(team_id, created_day) VALUES(?, 0)",
                    (t["team_id"],),
                )
            for d in body["deployments"]:
                conn.execute(
                    "INSERT INTO deployments(deployment_id, team_id, "
                    "criticality, windows) VALUES(?, ?, ?, ?)",
                    (d["deployment_id"], d["team_id"], d["criticality"],
                     json.dumps(d["windows"])),
                )
                conn.execute(
                    "INSERT INTO dep_versions(deployment_id, valid_from, "
                    "criticality, windows) VALUES(?, 0, ?, ?)",
                    (d["deployment_id"], d["criticality"],
                     json.dumps(d["windows"])),
                )
            for role, tok in (
                (ROLE_FEED, body["feed_token"]),
                (ROLE_SCANNER, body["scanner_token"]),
                (ROLE_OPS, body["ops_token"]),
            ):
                conn.execute(
                    "INSERT INTO current_token(role, team_id, token) "
                    "VALUES(?, NULL, ?)", (role, tok),
                )
                conn.execute(
                    "INSERT INTO token_hist(token, role, team_id) "
                    "VALUES(?, ?, NULL)", (tok, role),
                )
            for t in body["teams"]:
                conn.execute(
                    "INSERT INTO current_token(role, team_id, token) "
                    "VALUES(?, ?, ?)", (ROLE_TEAM, t["team_id"], t["token"]),
                )
                conn.execute(
                    "INSERT INTO token_hist(token, role, team_id) "
                    "VALUES(?, ?, ?)", (t["token"], ROLE_TEAM, t["team_id"]),
                )
            Store._meta_set(conn, "highest_day", 0)
        return 204, None

    def _load_reset(self, req):
        raw = req.raw_body
        try:
            body = json.loads(raw) if raw else None
        except Exception:
            raise ValidationError("body must be a JSON object")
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
        seen_teams = set()
        for t in teams:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                raise ValidationError("invalid team")
            check_id(t["team_id"], "team_id")
            if not isinstance(t["token"], str) or not t["token"]:
                raise ValidationError("token must be a non-empty string")
            if t["team_id"] in seen_teams:
                raise ValidationError("duplicate team_id")
            seen_teams.add(t["team_id"])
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
            if d["team_id"] not in seen_teams:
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

    # ------------------------------------------------------------------
    # POST /tokens
    # ------------------------------------------------------------------
    def tokens(self, conn, req):
        return self._do_tokens(conn, req)

    def _check_stale(self, conn, body):
        day = body.get("day")
        if day is not None and day < self.state.highest_day(conn):
            raise Conflict("stale_time")

    def _check_scan_day(self, conn, body):
        """Stage-4: a scan's day may be up to 14 lower than the highest
        accepted day (or the post-import scan floor); any lower is 409
        stale_time. Every other request keeps §3's rule (via _check_stale)."""
        day = body["day"]
        if day < self._scan_floor(conn):
            raise Conflict("stale_time")
        self.state.bump_day(conn, day)

    def _do_tokens(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        role = body.get("role")
        if role is None and "feed" in body:
            role = ROLE_FEED
        elif role is None and "scanner" in body:
            role = ROLE_SCANNER
        team_id = body["team_id"]
        if not self.state.team_exists(conn, team_id):
            raise NotFound("unknown team")
        if self.state.known_token(conn, body["token"]):
            raise Conflict("token_taken")
        day = body["day"]
        # Replace the caller's token.
        if role == ROLE_TEAM:
            cur = self.state.current_token(conn, ROLE_TEAM, team_id)
            if cur is not None:
                conn.execute(
                    "UPDATE current_token SET token=? WHERE role=? AND team_id=?",
                    (body["token"], ROLE_TEAM, team_id),
                )
            else:
                conn.execute(
                    "INSERT INTO current_token(role, team_id, token) "
                    "VALUES(?, ?, ?)", (ROLE_TEAM, team_id, body["token"]),
                )
            conn.execute(
                "INSERT INTO token_hist(token, role, team_id) "
                "VALUES(?, ?, ?)", (body["token"], ROLE_TEAM, team_id),
            )
        else:
            cur = self.state.current_token(conn, role)
            if cur is not None:
                conn.execute(
                    "UPDATE current_token SET token=? WHERE role=?",
                    (body["token"], role),
                )
            else:
                conn.execute(
                    "INSERT INTO current_token(role, team_id, token) "
                    "VALUES(?, NULL, ?)", (role, body["token"]),
                )
            conn.execute(
                "INSERT INTO token_hist(token, role, team_id) "
                "VALUES(?, ?, NULL)", (body["token"], role),
            )
        self.state.bump_day(conn, day)
        return 200, {"token": {"team_id": team_id, "day": day}}

    # ------------------------------------------------------------------
    # POST /releases
    # ------------------------------------------------------------------
    def releases(self, conn, req):
        return self._do_releases(conn, req)

    def _do_releases(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        eco = check_ecosystem(body.get("ecosystem"))
        package, version, day = body["package"], body["version"], body["day"]
        if self.state.release_exists(conn, eco, package, version):
            raise Conflict("already_released")
        requires = body.get("requires")
        # Store the requires as the published text (introduced/fixed as
        # written, or null).
        stored_requires = []
        if requires is not None:
            for r in requires:
                stored_requires.append({
                    "package": r["package"],
                    "range": {
                        "introduced": r["range"]["introduced"],
                        "fixed": r["range"]["fixed"],
                    },
                })
        conn.execute(
            "INSERT INTO releases(ecosystem, package, version, day, requires) "
            "VALUES(?, ?, ?, ?, ?)",
            (eco, package, version, day, json.dumps(stored_requires)),
        )
        self.state.bump_day(conn, day)
        return 201, {"release": self._release_public(eco, package, version,
                                                     day, stored_requires)}

    def _release_public(self, eco, package, version, day, requires):
        return {
            "ecosystem": eco,
            "package": package,
            "version": version,
            "day": day,
            "requires": requires,
        }

    # ------------------------------------------------------------------
    # POST /advisories
    # ------------------------------------------------------------------
    def advisories(self, conn, req):
        return self._do_advisories(conn, req)

    def _do_advisories(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        eco = check_ecosystem(body.get("ecosystem"))
        aid = body["advisory_id"]
        if self.state.advisory(conn, aid) is not None:
            raise Conflict("already_exists")
        ranges = parse_ranges(body["ranges"], eco)
        # Store the range bounds as the published text (spec stage-2).
        stored = [
            {"introduced": r["introduced"] if r["introduced"] is not None else None,
             "fixed": r["fixed"] if r["fixed"] is not None else None}
            for r in body["ranges"]
        ]
        day = body["day"]
        conn.execute(
            "INSERT INTO advisories(advisory_id, ecosystem, package, ranges, "
            "severity, likelihood, published_day, exploited_day) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, NULL)",
            (aid, eco, body["package"], json.dumps(stored), body["severity"],
             body["likelihood"], day),
        )
        self.state.bump_day(conn, day)
        # Publication may open exposures for deployments already running an
        # inside version.
        self._publication_may_open(conn, aid, day)
        return 201, {"advisory": self._advisory_public(aid, conn)}

    def _publication_may_open(self, conn, advisory_id, day):
        adv = self.state.advisory(conn, advisory_id)
        # Publication may open (or change) exposures for any deployment
        # running the advisory's package; recompute moment-based intervals.
        for d in self.state.all_deployments(conn):
            pkgs, _last = self.state.current_packages(conn, d["deployment_id"])
            if any(eco == adv["ecosystem"] and p == adv["package"]
                   for eco, p, _v in pkgs):
                self.state.recompute_exposures(conn, d["deployment_id"])

    def _advisory_public(self, advisory_id, conn):
        a = self.state.advisory(conn, advisory_id)
        return {
            "advisory_id": a["advisory_id"],
            "ecosystem": a["ecosystem"],
            "package": a["package"],
            "ranges": a["ranges_text"],
            "severity": a["severity"],
            "likelihood": a["likelihood"],
            "published_day": a["published_day"],
            "exploited_day": a["exploited_day"],
            "amended_day": a["amended_day"],
            "withdrawn_day": a["withdrawn_day"],
        }

    # ------------------------------------------------------------------
    # POST /advisories/{id}/exploited
    # ------------------------------------------------------------------
    def exploited(self, conn, req):
        return self._do_exploited(conn, req)

    def _do_exploited(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        aid = req.path_ids["advisory_id"]
        a = self.state.advisory(conn, aid)
        if a["withdrawn_day"] is not None:
            raise Conflict("withdrawn")
        if a["exploited_day"] is not None:
            raise Conflict("already_exploited")
        day = body["day"]
        since = body.get("since")
        if since is not None:
            if since < a["published_day"]:
                raise Conflict("before_publication")
            exploited_day = since
        else:
            exploited_day = day
        conn.execute(
            "UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
            (exploited_day, aid),
        )
        self.state.bump_day(conn, day)
        return 200, {"advisory": self._advisory_public(aid, conn)}

    # ------------------------------------------------------------------
    # GET /advisories/{id}
    # ------------------------------------------------------------------
    def advisory_get(self, conn, req):
        aid = req.path_ids["advisory_id"]
        return 200, {"advisory": self._advisory_public(aid, conn)}

    # ------------------------------------------------------------------
    # POST /advisories/{id}/amendments
    # ------------------------------------------------------------------
    def amendments(self, conn, req):
        return self._do_amendments(conn, req)

    def _do_amendments(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        aid = req.path_ids["advisory_id"]
        a = self.state.advisory(conn, aid)
        if a["withdrawn_day"] is not None:
            raise Conflict("withdrawn")
        day = body["day"]
        # Validate ranges against the advisory's ecosystem if present.
        if "ranges" in body:
            parse_ranges(body["ranges"], a["ecosystem"])
        stored_ranges = None
        if "ranges" in body:
            stored_ranges = [
                {"introduced": r["introduced"] if r["introduced"] is not None
                 else None,
                 "fixed": r["fixed"] if r["fixed"] is not None else None}
                for r in body["ranges"]
            ]
        severity = body.get("severity")
        conn.execute(
            "INSERT OR REPLACE INTO advisory_amendments"
            "(advisory_id, day, ranges, severity) VALUES(?, ?, ?, ?)",
            (aid, day,
             json.dumps(stored_ranges) if stored_ranges is not None else None,
             severity),
        )
        # Update the advisory's current values.
        if stored_ranges is not None:
            conn.execute(
                "UPDATE advisories SET ranges=? WHERE advisory_id=?",
                (json.dumps(stored_ranges), aid),
            )
        if severity is not None:
            conn.execute(
                "UPDATE advisories SET severity=? WHERE advisory_id=?",
                (severity, aid),
            )
        conn.execute(
            "UPDATE advisories SET amended_day=? WHERE advisory_id=?",
            (day, aid),
        )
        self.state.bump_day(conn, day)
        # Amendment changes coverage for deployments running the package.
        for d in self.state.all_deployments(conn):
            pkgs, _ = self.state.current_packages(conn, d["deployment_id"])
            if any(e == a["ecosystem"] and p == a["package"]
                   for e, p, _ in pkgs):
                self.state.recompute_exposures(conn, d["deployment_id"])
        return 200, {"advisory": self._advisory_public(aid, conn)}

    # ------------------------------------------------------------------
    # POST /advisories/{id}/withdrawal
    # ------------------------------------------------------------------
    def withdrawal(self, conn, req):
        return self._do_withdrawal(conn, req)

    def _do_withdrawal(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        aid = req.path_ids["advisory_id"]
        a = self.state.advisory(conn, aid)
        if a["withdrawn_day"] is not None:
            raise Conflict("withdrawn")
        day = body["day"]
        conn.execute(
            "UPDATE advisories SET withdrawn_day=? WHERE advisory_id=?",
            (day, aid),
        )
        self.state.bump_day(conn, day)
        # Withdrawal closes exposures from day onward.
        for d in self.state.all_deployments(conn):
            pkgs, _ = self.state.current_packages(conn, d["deployment_id"])
            if any(e == a["ecosystem"] and p == a["package"]
                   for e, p, _ in pkgs):
                self.state.recompute_exposures(conn, d["deployment_id"])
        return 200, {"advisory": self._advisory_public(aid, conn)}

    # ------------------------------------------------------------------
    # POST /acceptances
    # ------------------------------------------------------------------
    def acceptances(self, conn, req):
        return self._do_acceptances(conn, req)

    def _do_acceptances(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        role, team_id = req.caller
        dep = body["deployment_id"]
        aid = body["advisory_id"]
        row = self.state.deployment(conn, dep)
        if row is None:
            raise NotFound("unknown deployment")
        if role == ROLE_TEAM and row["team_id"] != team_id:
            raise NotFound("unknown deployment")
        day = body["day"]
        until = body["until"]
        # 409 not_exposed: no open exposure to this advisory (incl. unknown).
        adv = self.state.advisory(conn, aid)
        if adv is None:
            raise Conflict("not_exposed")
        open_row = self.state.open_exposure_row(conn, dep, aid)
        if open_row is None:
            raise Conflict("not_exposed")
        conn.execute(
            "INSERT OR REPLACE INTO acceptances"
            "(deployment_id, advisory_id, from_day, until_day, day) "
            "VALUES(?, ?, ?, ?, ?)",
            (dep, aid, day, until, day),
        )
        self.state.bump_day(conn, day)
        return 201, {"acceptance": {
            "deployment_id": dep,
            "advisory_id": aid,
            "from": day,
            "until": until,
        }}

    # ------------------------------------------------------------------
    # Reading what was known (stage-4 `known` parameter)
    # ------------------------------------------------------------------
    def _known_state(self, conn, known):
        """The fleet as the service knew it at the end of day `known`:
        the state after every accepted request whose day is at most `known`
        (i.e. before it first accepted a request with a day greater than
        `known`). Rows dated > known are excluded by their date, and for
        same-day replacements the last accepted (highest rowid) wins,
        matching the order the service accepted them. Returns a dict of
        filtered row-lists."""
        def q(sql, args=()):
            return [dict(r) for r in
                    conn.execute(sql, args).fetchall()]

        releases = q("SELECT * FROM releases WHERE day<=?", (known,))
        advisories = q("SELECT * FROM advisories WHERE published_day<=?",
                       (known,))
        # Last accepted scan per (deployment, day) at or before known.
        scans = q(
            "SELECT s.* FROM scans s WHERE s.day<=? AND s.rowid IN "
            "(SELECT MAX(rowid) FROM scans WHERE day<=? "
            "GROUP BY deployment_id, day)", (known, known))
        dep_versions = q(
            "SELECT * FROM dep_versions WHERE valid_from<=?", (known,))
        plans = q("SELECT * FROM plans WHERE day<=?", (known,))
        yanks = q("SELECT * FROM yanks WHERE day<=?", (known,))
        freezes = q("SELECT * FROM freezes WHERE day<=?", (known,))
        acceptances = q("SELECT * FROM acceptances WHERE day<=?",
                        (known,))
        return {
            "day": known,
            "releases": releases,
            "advisories": advisories,
            "scans": scans,
            "dep_versions": dep_versions,
            "plans": plans,
            "yanks": yanks,
            "freezes": freezes,
            "acceptances": acceptances,
        }

    # ------------------------------------------------------------------
    # POST /deployments/{id}/scans
    # ------------------------------------------------------------------
    def scans(self, conn, req):
        return self._do_scans(conn, req)

    def _do_scans(self, conn, req):
        body = req.body
        self._check_scan_day(conn, body)
        dep = req.path_ids["deployment_id"]
        day = body["day"]
        pkgs = body["packages"]
        # Validate all packages are released (in their ecosystem).
        for p in pkgs:
            eco = check_ecosystem(p.get("ecosystem"))
            if not self.state.release_exists(conn, eco, p["package"],
                                             p["version"]):
                raise Conflict("unknown_release")
        # A scan of the same day replaces the earlier one (spec §8), so
        # upsert on (deployment_id, day).
        conn.execute(
            "INSERT INTO scans(deployment_id, day, packages) VALUES(?, ?, ?) "
            "ON CONFLICT(deployment_id, day) DO UPDATE SET packages=excluded.packages",
            (dep, day,
             json.dumps([[check_ecosystem(p.get("ecosystem")),
                          p["package"], p["version"]] for p in pkgs])),
        )
        self.state.bump_day(conn, day)
        self.state.recompute_exposures(conn, dep)
        return 200, {"deployment": self._deployment_public(conn, dep)}

    def _deployment_public(self, conn, deployment_id, as_of=None):
        row = self.state.deployment(conn, deployment_id)
        if as_of is None:
            pkgs, _ = self.state.current_packages(conn, deployment_id)
            last_scan = self.state.last_scan_day(conn, deployment_id)
            crit = row["criticality"]
            windows = json.loads(row["windows"])
        else:
            pkgs, _ = self.state.current_packages(
                conn, deployment_id, day=as_of)
            # last_scan_day = highest day among scans up to as_of
            srow = conn.execute(
                "SELECT MAX(day) AS d FROM scans WHERE deployment_id=? "
                "AND day<=?", (deployment_id, as_of)
            ).fetchone()
            last_scan = srow["d"] if srow and srow["d"] is not None else None
            crit, windows = self.state.criticality_at(
                conn, deployment_id, as_of)
        # packages in order of ecosystem name then package name, with the
        # version text the relevant scan wrote.
        out_pkgs = []
        if as_of is None:
            for eco, p, v in pkgs:
                vtext = self.state._stored_version_text_by_key(
                    conn, deployment_id, eco, p)
                out_pkgs.append(
                    {"ecosystem": eco, "package": p, "version": vtext})
        else:
            # Get the stored version texts from the scan at as_of
            srow = conn.execute(
                "SELECT packages FROM scans WHERE deployment_id=? AND day<=? "
                "ORDER BY day DESC LIMIT 1", (deployment_id, as_of)
            ).fetchone()
            vtexts = {}
            if srow is not None:
                for e, p, vtext in json.loads(srow["packages"]):
                    vtexts[(e, p)] = vtext
            for eco, p, v in pkgs:
                vtext = vtexts.get((eco, p), "0.0.0")
                out_pkgs.append(
                    {"ecosystem": eco, "package": p, "version": vtext})
        return {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": crit,
            "windows": windows,
            "packages": out_pkgs,
            "last_scan_day": last_scan,
        }

    # ------------------------------------------------------------------
    # GET /deployments/{id}
    # ------------------------------------------------------------------
    def deployment_get(self, conn, req):
        dep = req.path_ids["deployment_id"]
        as_of_s = req.query.get("as_of", [None])[0]
        as_of = None
        if as_of_s is not None:
            try:
                as_of = int(as_of_s)
            except (TypeError, ValueError):
                raise ValidationError("as_of must be an integer")
            if as_of < 0 or as_of > self.state.highest_day(conn):
                raise ValidationError("as_of out of range")
            self._check_as_of_floor(conn, as_of)
        return 200, {"deployment": self._deployment_public(conn, dep, as_of)}

    # ------------------------------------------------------------------
    # POST /deployments/{id}/changes
    # ------------------------------------------------------------------
    def changes(self, conn, req):
        return self._do_changes(conn, req)

    def _do_changes(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        dep = req.path_ids["deployment_id"]
        day = body["day"]
        row = self.state.deployment(conn, dep)
        new_crit = body.get("criticality", row["criticality"])
        new_windows = body.get("windows", json.loads(row["windows"]))
        conn.execute(
            "UPDATE deployments SET criticality=?, windows=? "
            "WHERE deployment_id=?",
            (new_crit, json.dumps(new_windows), dep),
        )
        conn.execute(
            "INSERT INTO dep_versions(deployment_id, valid_from, "
            "criticality, windows) VALUES(?, ?, ?, ?)",
            (dep, day, new_crit, json.dumps(new_windows)),
        )
        self.state.bump_day(conn, day)
        return 200, {"deployment": self._deployment_public(conn, dep)}

    # ------------------------------------------------------------------
    # GET /exposures
    # ------------------------------------------------------------------
    def exposures(self, conn, req):
        role, team_id = req.caller
        query = req.query
        dep_filter = query.get("deployment_id", [None])[0]
        limit_s = query.get("limit", [None])[0]
        after = query.get("after", [None])[0]
        eco_filter = query.get("ecosystem", [None])[0]
        as_of_s = query.get("as_of", [None])[0]
        known_s = query.get("known", [None])[0]
        if eco_filter is not None:
            eco_filter = check_ecosystem(eco_filter)

        if dep_filter is not None:
            check_id(dep_filter, "deployment_id")
            row = self.state.deployment(conn, dep_filter)
            if row is None:
                raise NotFound("unknown deployment")
            if role == ROLE_TEAM and row["team_id"] != team_id:
                raise NotFound("unknown deployment")

        if limit_s is None:
            limit = 100
        else:
            try:
                limit = int(limit_s)
            except (TypeError, ValueError):
                raise ValidationError("limit must be an integer")
            if not (1 <= limit <= 500):
                raise ValidationError("limit out of range")

        after_key = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2:
                raise ValidationError("after must be <deployment_id>/<advisory_id>")
            check_id(parts[0], "deployment_id")
            check_id(parts[1], "advisory_id")
            after_key = (parts[0], parts[1])

        # as_of: checked after limit and after
        as_of = None
        if as_of_s is not None:
            try:
                as_of = int(as_of_s)
            except (TypeError, ValueError):
                raise ValidationError("as_of must be an integer")
            if as_of < 0 or as_of > self.state.highest_day(conn):
                raise ValidationError("as_of out of range")
            self._check_as_of_floor(conn, as_of)

        # known: checked after as_of; requires as_of. A day from as_of up to
        # the highest accepted day. After a v3/v4 import, also at least the
        # doc's highest day (the scan floor), which is the earliest day the
        # imported state records.
        known = None
        if known_s is not None:
            if as_of is None:
                raise ValidationError("known requires as_of")
            try:
                known = int(known_s)
            except (TypeError, ValueError):
                raise ValidationError("known must be an integer")
            if known < as_of or known > self.state.highest_day(conn):
                raise ValidationError("known out of range")
            sf = Store._meta_get(conn, "scan_floor")
            if sf is not None and known < int(sf):
                raise ValidationError("known out of range")

        # With `known`, the response shows day as_of as the service knew it
        # at the end of day known: recompute the exposures from the request
        # log (only requests with day <= known count) and read them at as_of.
        known_state = None
        if known is not None:
            known_state = self._known_state(conn, known)

        day = as_of if as_of is not None else self.state.highest_day(conn)
        if known_state is not None:
            # The day read is as_of (the day being shown); accepted_until,
            # overdue and fix_by are all relative to it.
            rows = self._exposures_known(conn, known_state, day, day_read=day)
        else:
            rows = self.state.exposures_open_on(conn, day)
        if role == ROLE_TEAM:
            rows = [r for r in rows
                    if self.state.deployment_team(conn, r["deployment_id"]) == team_id]
        if dep_filter is not None:
            rows = [r for r in rows if r["deployment_id"] == dep_filter]
        if eco_filter is not None:
            rows = [r for r in rows if r["ecosystem"] == eco_filter]
        if after_key is not None:
            rows = [r for r in rows
                    if (r["deployment_id"], r["advisory_id"]) > after_key]

        # With as_of, the version is the one the deployment ran at end of
        # that day (the exposure row's version may have been refreshed by a
        # later scan).
        if as_of is not None:
            for r in rows:
                pkgs_asof, _ = self.state.current_packages(
                    conn, r["deployment_id"], day=as_of)
                for e, p, v in pkgs_asof:
                    if e == r["ecosystem"] and p == r["package"]:
                        r["version"] = self._stored_version_text_at(
                            conn, r["deployment_id"], e, p, as_of)
                        break

        page = rows[:limit]
        has_more = len(rows) > limit
        out = []
        for r in page:
            via = self.state.via_for(conn, r["deployment_id"],
                                     r["ecosystem"], r["package"])
            if as_of is not None:
                via = self._via_for_as_of(conn, r["deployment_id"],
                                          r["ecosystem"], r["package"], as_of)
            out.append({
                "deployment_id": r["deployment_id"],
                "advisory_id": r["advisory_id"],
                "ecosystem": r["ecosystem"],
                "package": r["package"],
                "version": r["version"],
                "via": via,
                "opened_day": r["opened_day"],
                "fix_by": r["fix_by"],
                "exploited": r["exploited"],
                "overdue": r["overdue"],
                "accepted_until": r.get("accepted_until"),
            })
        return 200, {"exposures": out, "has_more": has_more}

    def _exposures_known(self, conn, ks, as_of, day_read):
        """Open exposures on day as_of as the service knew them at end of
        day known (state filtered by the request log), with fix_by/overdue
        using the severity on the day read."""
        rows = []
        advisories = {a["advisory_id"]: a for a in
                      [self._adv_from_row(a) for a in ks["advisories"]]}
        # For each deployment, the day of its latest known scan up to as_of.
        dep_lastscan = {}
        for s in ks["scans"]:
            d = s["deployment_id"]
            if s["day"] > as_of:
                continue
            prev = dep_lastscan.get(d)
            if prev is None or s["day"] > prev:
                dep_lastscan[d] = s["day"]
        # Build running version per dep at as_of (from that latest known scan).
        dep_pkgs = {}
        for d in dep_lastscan:
            latest = [s for s in ks["scans"]
                      if s["deployment_id"] == d and s["day"] ==
                      dep_lastscan[d]][0]
            pkgs = {}
            for e, p, vtext in json.loads(latest["packages"]):
                pkgs[(e, p)] = vtext
            dep_pkgs[d] = pkgs
        for d in dep_lastscan:
            pkgs = dep_pkgs.get(d, {})
            for a_row in advisories.values():
                aid = a_row["advisory_id"]
                eco, pkg = a_row["ecosystem"], a_row["package"]
                if (eco, pkg) not in pkgs:
                    continue
                vkey = parse_version(eco, pkgs[(eco, pkg)])
                # In range at as_of (known advisory values = published,
                # since v3 never amended; but honour known amendments if any).
                if not ranges_contain(vkey, a_row["ranges"]):
                    continue
                # Open at as_of: started holding on some day <= as_of.
                opened = self._known_open_day(
                    conn, ks, d, a_row, as_of)
                if opened is None:
                    continue
                # Still open (not closed after as_of): check no known
                # close before as_of then reopen; simplified: it is open at
                # as_of and stays open until a later known scan/withdrawal.
                fix_by = self.state.fix_by_for(
                    a_row["severity"], opened)
                accepted_until = self._known_acceptance(
                    ks, d, aid, day_read)
                row = {
                    "deployment_id": d,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": pkgs[(eco, pkg)],
                    "opened_day": opened,
                    "fix_by": fix_by,
                    "exploited": (a_row["exploited_day"] is not None
                                  and a_row["exploited_day"] <= as_of),
                    "overdue": (accepted_until is None
                                and day_read > fix_by),
                    "accepted_until": accepted_until,
                }
                rows.append(row)
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return rows

    def _known_acceptance(self, ks, dep_id, aid, day):
        best = None
        for ac in ks["acceptances"]:
            if ac["deployment_id"] == dep_id and ac["advisory_id"] == aid:
                if ac["from_day"] <= day <= ac["until_day"]:
                    if best is None or ac["until_day"] > best:
                        best = ac["until_day"]
        return best

    def _adv_from_row(self, a):
        eco = a["ecosystem"]
        parsed = []
        for r in json.loads(a["ranges"]):
            parsed.append({
                "introduced": parse_version(eco, r["introduced"])
                if r["introduced"] is not None else None,
                "fixed": parse_version(eco, r["fixed"])
                if r["fixed"] is not None else None,
            })
        a = dict(a)
        a["ranges"] = parsed
        return a

    def _known_open_day(self, conn, ks, dep_id, a_row, as_of):
        """The day rule 2 first started to hold (per the known request log)
        for (dep, advisory), at or before as_of, or None."""
        # Candidate days: published_day and known scan days up to as_of.
        days = set([a_row["published_day"]])
        for s in ks["scans"]:
            if s["deployment_id"] == dep_id and s["day"] <= as_of:
                days.add(s["day"])
        days.add(0)
        for d in sorted(days):
            if d > as_of:
                break
            # running version at d (latest known scan up to d)
            latest = None
            for s in ks["scans"]:
                if s["deployment_id"] == dep_id and s["day"] <= d:
                    if latest is None or s["day"] > latest["day"]:
                        latest = s
            if latest is None:
                continue
            pkgs = {}
            for e, p, vtext in json.loads(latest["packages"]):
                pkgs[(e, p)] = vtext
            vkey = pkgs.get((a_row["ecosystem"], a_row["package"]))
            if vkey is None:
                continue
            vkey = parse_version(a_row["ecosystem"], vkey)
            if ranges_contain(vkey, a_row["ranges"]):
                return d
        return None

    def _check_as_of_floor(self, conn, as_of):
        """After importing a stage-2 doc, as_of must be at least the
        highest day the document recorded."""
        floor = Store._meta_get(conn, "as_of_floor")
        if floor is not None and as_of < int(floor):
            raise ValidationError("as_of out of range")

    def _scan_floor(self, conn):
        """The lowest day a scan may carry: highest accepted day minus 14,
        or the post-v3/v4-import scan floor (whichever is higher)."""
        floor = self.state.highest_day(conn) - 14
        sf = Store._meta_get(conn, "scan_floor")
        if sf is not None and int(sf) > floor:
            floor = int(sf)
        return floor

    def _stored_version_text_at(self, conn, deployment_id, eco, package, day):
        """The stored version text for (eco, package) from the deployment's
        latest scan at or before `day`, or None."""
        row = conn.execute(
            "SELECT packages FROM scans WHERE deployment_id=? AND day<=? "
            "ORDER BY day DESC LIMIT 1", (deployment_id, day)
        ).fetchone()
        if row is None:
            return None
        for e, p, vtext in json.loads(row["packages"]):
            if e == eco and p == package:
                return vtext
        return None

    def _via_for_as_of(self, conn, deployment_id, eco, package, day):
        """via computed from packages as of the end of `day`."""
        pkgs, _last = self.state.current_packages(conn, deployment_id, day=day)
        if not any(e == eco and p == package for e, p, _ in pkgs):
            return []
        running = {(e, p): v for e, p, v in pkgs}
        target = (eco, package)
        if target not in running:
            return []
        # Get stored version texts for packages as of day
        row = conn.execute(
            "SELECT packages FROM scans WHERE deployment_id=? AND day<=? "
            "ORDER BY day DESC LIMIT 1", (deployment_id, day)
        ).fetchone()
        vtexts = {}
        if row is not None:
            for e, p, vtext in json.loads(row["packages"]):
                vtexts[(e, p)] = vtext
        edges = {}
        for e, p, v in pkgs:
            vtext = vtexts.get((e, p))
            if vtext is None:
                continue
            reqs = self.state.release_requires(conn, e, p, vtext)
            for r in reqs:
                t = (e, r["package"])
                if t in running:
                    edges.setdefault((e, p), []).append(t)
        required_by = set()
        for src, targets in edges.items():
            for t in targets:
                required_by.add(t)
        rev = {}
        for src, targets in edges.items():
            for t in targets:
                rev.setdefault(t, []).append(src)
        visited = set()
        stack = [target]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            for src in rev.get(cur, []):
                if src not in visited:
                    stack.append(src)
        tops = []
        for e, p, v in pkgs:
            key = (e, p)
            if key in visited and key not in required_by:
                tops.append(p)
        return tops

    # ------------------------------------------------------------------
    # POST /plans
    # ------------------------------------------------------------------
    def plans(self, conn, req):
        return self._do_plans(conn, req)

    def _do_plans(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        day = body["day"]
        slots = body["slots"]
        if self.state.plan_for_day(conn, day) is not None:
            raise Conflict("already_planned")
        upgrades = self._plan_upgrades(conn, day, slots)
        conn.execute(
            "INSERT INTO plans(day, slots, upgrades) VALUES(?, ?, ?)",
            (day, slots, json.dumps(upgrades)),
        )
        self.state.bump_day(conn, day)
        return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

    def _plan_upgrades(self, conn, day, slots):
        """Stage-3 plan policy. Returns list of
        {"deployment_id", "ecosystem", "package", "version"} in selection
        order. Rule 3 (with third sentence) and rule 4 (replaced) apply.
        Upgrades of one wren/heron/crane package to the same version take
        one slot together; a plain upgrade takes a slot of its own.
        Frozen deployments and yanked releases are excluded."""
        if slots == 0:
            return []
        day_mod = day % 7
        candidates = []  # (neg_weight, dep_id, adv_id, eco, package)
        for d in self.state.all_deployments(conn):
            dep_id = d["deployment_id"]
            windows = json.loads(d["windows"])
            if day_mod not in windows:
                continue
            if self.state.deployment_frozen_on(conn, dep_id, day):
                continue
            pkgs, _last = self.state.current_packages(conn, dep_id)
            for eco, p, v in pkgs:
                for adv in self.state.all_advisories(conn):
                    if adv["ecosystem"] != eco or adv["package"] != p:
                        continue
                    if not ranges_contain(v, adv["ranges"]):
                        continue
                    row = self.state.open_exposure_row(
                        conn, dep_id, adv["advisory_id"], day)
                    if row is None:
                        continue
                    # Stage-4: rule 4 does not count an exposure accepted
                    # on the plan's day.
                    if self.state.acceptance_for(conn, dep_id,
                                                 adv["advisory_id"], day) is not None:
                        continue
                    if not self._any_closing_version(
                            conn, dep_id, adv["advisory_id"], eco, p):
                        continue
                    weight = self.state.weight_of(conn, row, day)
                    candidates.append((
                        -weight, dep_id, adv["advisory_id"], eco, p,
                    ))
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))

        plan = {}  # dep_id -> {eco: (package, version_text, version_key)}
        upgrades = []
        upgraded_pkgs = set()  # (dep_id, eco, package)

        def slots_cost(new_upgrade):
            eco, p, vkey = new_upgrade
            if eco == "plain":
                return 1
            for u in upgrades:
                if u["_gkey"] == (eco, p, vkey):
                    return 0
            return 1

        def total_slots():
            return sum(u["_slots"] for u in upgrades)

        def rule3_ok(dep_id, new_pkg, new_vkey, new_eco):
            pkgs, _ = self.state.current_packages(conn, dep_id)
            running = {}
            for e, p, v in pkgs:
                running[(e, p)] = v
            if dep_id in plan:
                for e, (p, _vt, vk) in plan[dep_id].items():
                    running[(e, p)] = vk
            running[(new_eco, new_pkg)] = new_vkey
            upgraded_set = set()
            if dep_id in plan:
                for e, (p, _vt, _vk) in plan[dep_id].items():
                    upgraded_set.add((e, p))
            upgraded_set.add((new_eco, new_pkg))
            return self._rule3_check(conn, dep_id, running, upgraded_set)

        def pick_version(dep_id, adv_id, eco, package):
            row = self.state.open_exposure_row(conn, dep_id, adv_id)
            running = row["version_key"] if row else None
            if running is None:
                return None
            adv = self.state.advisory(conn, adv_id)
            newer = self.state.newer_releases(conn, eco, package, running)
            for vtext, vkey in newer:
                if self.state.yanked(conn, eco, package, vtext):
                    continue
                if ranges_contain(vkey, adv["ranges"]):
                    continue
                if rule3_ok(dep_id, package, vkey, eco):
                    return (vtext, vkey)
            return None

        while True:
            added_this_walk = False
            for neg_w, dep_id, adv_id, eco, p in candidates:
                if (dep_id, eco, p) in upgraded_pkgs:
                    continue
                target = pick_version(dep_id, adv_id, eco, p)
                if target is None:
                    continue
                target_text, target_key = target
                cost = slots_cost((eco, p, target_key))
                if total_slots() + cost > slots:
                    continue
                if dep_id not in plan:
                    plan[dep_id] = {}
                plan[dep_id][eco] = (p, target_text, target_key)
                upgraded_pkgs.add((dep_id, eco, p))
                gkey = None if eco == "plain" else (eco, p, target_key)
                upgrades.append({
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": p,
                    "version": target_text,
                    "_gkey": gkey,
                    "_slots": cost,
                })
                added_this_walk = True
            if added_this_walk:
                continue
            # Rule 4: find the first exposure that a set of upgrades of its
            # deployment would close, allowed by rule 3, fewest upgrades.
            set_added = False
            for neg_w, dep_id, adv_id, eco, p in candidates:
                if (dep_id, eco, p) in upgraded_pkgs:
                    continue
                set_found = self._find_closing_set(
                    conn, dep_id, adv_id, eco, p, plan, upgrades,
                    upgraded_pkgs, slots, slots_cost, total_slots,
                    rule3_ok, pick_version)
                if set_found:
                    if dep_id not in plan:
                        plan[dep_id] = {}
                    for e, pp, vt, vk in set_found:
                        plan[dep_id][e] = (pp, vt, vk)
                        upgraded_pkgs.add((dep_id, e, pp))
                        cost = slots_cost((e, pp, vk))
                        gkey = None if e == "plain" else (e, pp, vk)
                        upgrades.append({
                            "deployment_id": dep_id,
                            "ecosystem": e,
                            "package": pp,
                            "version": vt,
                            "_gkey": gkey,
                            "_slots": cost,
                        })
                    set_added = True
                    break
            if not set_added:
                break

        for u in upgrades:
            u.pop("_gkey", None)
            u.pop("_slots", None)
        return upgrades

    def _rule3_check(self, conn, dep_id, running, upgraded_set):
        """Rule 3 third sentence: every requirement of an upgraded package
        holds, and so does every requirement on an upgraded package."""
        pkgs, _ = self.state.current_packages(conn, dep_id)
        for e, p in upgraded_set:
            vkey = running.get((e, p))
            if vkey is None:
                continue
            vtext = self._hyp_version_text(conn, dep_id, e, p, vkey)
            if vtext is None:
                continue
            reqs = self.state.release_requires(conn, e, p, vtext)
            for r in reqs:
                tvk = running.get((e, r["package"]))
                if tvk is None:
                    return False
                if not range_inside(tvk, r["introduced"], r["fixed"]):
                    return False
        for e, p, v in pkgs:
            if (e, p) in upgraded_set:
                continue
            vkey = running.get((e, p))
            if vkey is None:
                continue
            vtext = self._hyp_version_text(conn, dep_id, e, p, vkey)
            if vtext is None:
                continue
            reqs = self.state.release_requires(conn, e, p, vtext)
            for r in reqs:
                if (e, r["package"]) in upgraded_set:
                    tvk = running.get((e, r["package"]))
                    if tvk is None:
                        return False
                    if not range_inside(tvk, r["introduced"], r["fixed"]):
                        return False
        return True

    def _hyp_version_text(self, conn, dep_id, eco, package, vkey):
        """Find the version text matching vkey for (eco, package).
        Check the deployment's latest scan first (only if the scan's
        version matches vkey), then the releases table."""
        row = conn.execute(
            "SELECT packages FROM scans WHERE deployment_id=? "
            "ORDER BY day DESC LIMIT 1", (dep_id,)
        ).fetchone()
        if row is not None:
            for e, p, vtext in json.loads(row["packages"]):
                if e == eco and p == package:
                    try:
                        if parse_version(eco, vtext) == vkey:
                            return vtext
                    except ValidationError:
                        pass
        # The version is an upgrade target not in the scan; search releases.
        rows = conn.execute(
            "SELECT version FROM releases WHERE ecosystem=? AND package=?",
            (eco, package)
        ).fetchall()
        for r in rows:
            try:
                if parse_version(eco, r["version"]) == vkey:
                    return r["version"]
            except ValidationError:
                continue
        return None

    def _any_closing_version(self, conn, dep_id, adv_id, eco, package):
        row = self.state.open_exposure_row(conn, dep_id, adv_id)
        if row is None:
            return False
        running = row["version_key"]
        adv = self.state.advisory(conn, adv_id)
        newer = self.state.newer_releases(conn, eco, package, running)
        for vtext, vkey in newer:
            if self.state.yanked(conn, eco, package, vtext):
                continue
            if not ranges_contain(vkey, adv["ranges"]):
                return True
        return False

    def _find_closing_set(self, conn, dep_id, adv_id, eco, package,
                          plan, upgrades, upgraded_pkgs, slots,
                          slots_cost, total_slots, rule3_ok, pick_version):
        """Find a set of upgrades for dep_id that closes the exposure and
        is allowed by rule 3, fewest upgrades. Returns list of
        (eco, package, version_text, version_key) or None.

        Strategy: start with the target upgrade, then iteratively add the
        fewest additional upgrades needed to make rule 3 hold. Check after
        each addition whether rule 3 holds; if it does and the total cost
        fits, return the set."""
        target = pick_version(dep_id, adv_id, eco, package)
        if target is None:
            row = self.state.open_exposure_row(conn, dep_id, adv_id)
            running_key = row["version_key"] if row else None
            if running_key is None:
                return None
            adv = self.state.advisory(conn, adv_id)
            newer = self.state.newer_releases(conn, eco, package,
                                              running_key)
            for vtext, vkey in newer:
                if self.state.yanked(conn, eco, package, vtext):
                    continue
                if ranges_contain(vkey, adv["ranges"]):
                    continue
                target = (vtext, vkey)
                break
            if target is None:
                return None
        target_text, target_key = target
        set_upgrades = [(eco, package, target_text, target_key)]
        
        # Iteratively add needed packages until rule 3 holds.
        for _iteration in range(10):  # bounded
            if self._set_rule3_ok(conn, dep_id, set_upgrades, plan,
                                  upgraded_pkgs):
                total_cost = sum(
                    slots_cost((u[0], u[1], u[3])) for u in set_upgrades)
                if total_slots() + total_cost <= slots:
                    return set_upgrades
                return None
            to_add = self._find_rule3_violation(
                conn, dep_id, set_upgrades, plan, upgraded_pkgs)
            if to_add is None:
                return None  # rule 3 can't be satisfied
            e2, p2 = to_add
            # Skip if already in the set or already planned
            if any(u[0] == e2 and u[1] == p2 for u in set_upgrades):
                continue
            if (dep_id, e2, p2) in upgraded_pkgs:
                continue
            if e2 in plan.get(dep_id, {}):
                continue
            # Pick the oldest version that helps
            t2 = self._pick_dep_version(
                conn, dep_id, e2, p2, plan, upgraded_pkgs,
                set_upgrades)
            if t2 is None:
                return None
            set_upgrades.append((e2, p2, t2[0], t2[1]))
        # If we looped out, check one more time
        if self._set_rule3_ok(conn, dep_id, set_upgrades, plan,
                              upgraded_pkgs):
            total_cost = sum(
                slots_cost((u[0], u[1], u[3])) for u in set_upgrades)
            if total_slots() + total_cost <= slots:
                return set_upgrades
        return None

    def _set_rule3_ok(self, conn, dep_id, set_upgrades, plan,
                      upgraded_pkgs):
        """Check rule 3 for the hypothetical state after applying
        set_upgrades on top of the existing plan."""
        pkgs, _ = self.state.current_packages(conn, dep_id)
        running = {}
        for e, p, v in pkgs:
            running[(e, p)] = v
        if dep_id in plan:
            for e, (p, _vt, vk) in plan[dep_id].items():
                running[(e, p)] = vk
        upgraded_set = set()
        if dep_id in plan:
            for e, (p, _vt, _vk) in plan[dep_id].items():
                upgraded_set.add((e, p))
        for e, p, _vt, vk in set_upgrades:
            running[(e, p)] = vk
            upgraded_set.add((e, p))
        return self._rule3_check(conn, dep_id, running, upgraded_set)

    def _find_rule3_violation(self, conn, dep_id, set_upgrades, plan,
                              upgraded_pkgs):
        """Find the first (eco, package) whose upgrade would fix a rule 3
        violation. Returns (eco, package) or None if no violation found."""
        pkgs, _ = self.state.current_packages(conn, dep_id)
        running = {}
        for e, p, v in pkgs:
            running[(e, p)] = v
        if dep_id in plan:
            for e, (p, _vt, vk) in plan[dep_id].items():
                running[(e, p)] = vk
        upgraded_set = set()
        if dep_id in plan:
            for e, (p, _vt, _vk) in plan[dep_id].items():
                upgraded_set.add((e, p))
        for e, p, _vt, vk in set_upgrades:
            running[(e, p)] = vk
            upgraded_set.add((e, p))
        # Check requirements of upgraded packages
        for e, p in sorted(upgraded_set):
            vkey = running.get((e, p))
            if vkey is None:
                continue
            vtext = self._hyp_version_text(conn, dep_id, e, p, vkey)
            if vtext is None:
                continue
            reqs = self.state.release_requires(conn, e, p, vtext)
            for r in reqs:
                tvk = running.get((e, r["package"]))
                if tvk is None:
                    return (e, r["package"])
                if not range_inside(tvk, r["introduced"], r["fixed"]):
                    # The required package is running a version outside the
                    # range. We need to upgrade it.
                    return (e, r["package"])
        # Check requirements on upgraded packages
        for e, p, v in sorted((e, p, v) for e, p, v in pkgs):
            if (e, p) in upgraded_set:
                continue
            vkey = running.get((e, p))
            if vkey is None:
                continue
            vtext = self._hyp_version_text(conn, dep_id, e, p, vkey)
            if vtext is None:
                continue
            reqs = self.state.release_requires(conn, e, p, vtext)
            for r in reqs:
                if (e, r["package"]) in upgraded_set:
                    tvk = running.get((e, r["package"]))
                    if tvk is None:
                        return (e, r["package"])
                    if not range_inside(tvk, r["introduced"], r["fixed"]):
                        return (e, p)
        return None

    def _pick_dep_version(self, conn, dep_id, eco, package, plan,
                          upgraded_pkgs, set_upgrades):
        """Pick the oldest released, not-yanked version for (eco, package)
        that is newer than the one the deployment runs (or the current
        version if it already satisfies the requirement). The full rule 3
        check is done by the caller (_set_rule3_ok in the loop)."""
        pkgs, _ = self.state.current_packages(conn, dep_id)
        running = {}
        for e, p, v in pkgs:
            running[(e, p)] = v
        if dep_id in plan:
            for e, (p, _vt, vk) in plan[dep_id].items():
                running[(e, p)] = vk
        for e, p, _vt, vk in set_upgrades:
            running[(e, p)] = vk
        cur_vkey = running.get((eco, package))
        if cur_vkey is None:
            return None
        # Get the current version text
        cur_vtext = self._hyp_version_text(conn, dep_id, eco, package,
                                           cur_vkey)
        if cur_vtext is None:
            return None
        # Try newer versions first (oldest first)
        newer = self.state.newer_releases(conn, eco, package, cur_vkey)
        for vtext, vkey in newer:
            if self.state.yanked(conn, eco, package, vtext):
                continue
            return (vtext, vkey)
        # No newer version: return the current one
        return (cur_vtext, cur_vkey)

    def _pick_upgrade_version(self, conn, dep_id, adv_id, eco, package):
        """Oldest released, not-yanked version newer than the one the
        deployment runs that lies outside every range of the advisory,
        named as released. Returns (stored_text, key) or None."""
        row = self.state.open_exposure_row(conn, dep_id, adv_id)
        running = row["version_key"] if row else None
        if running is None:
            return None
        adv = self.state.advisory(conn, adv_id)
        newer = self.state.newer_releases(conn, eco, package, running)
        for vtext, vkey in newer:
            if self.state.yanked(conn, eco, package, vtext):
                continue
            if not ranges_contain(vkey, adv["ranges"]):
                return (vtext, vkey)
        return None

    # ------------------------------------------------------------------
    # POST /yanks
    # ------------------------------------------------------------------
    def yanks(self, conn, req):
        return self._do_yanks(conn, req)

    def _do_yanks(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        eco = check_ecosystem(body.get("ecosystem"))
        package, version, day = body["package"], body["version"], body["day"]
        if not self.state.release_exists(conn, eco, package, version):
            raise Conflict("unknown_release")
        if self.state.yanked(conn, eco, package, version):
            raise Conflict("already_yanked")
        conn.execute(
            "INSERT INTO yanks(ecosystem, package, version, day) "
            "VALUES(?, ?, ?, ?)", (eco, package, version, day),
        )
        self.state.bump_day(conn, day)
        return 200, {"yank": {"ecosystem": eco, "package": package,
                              "version": version, "day": day}}

    # ------------------------------------------------------------------
    # POST /freezes
    # ------------------------------------------------------------------
    def freezes(self, conn, req):
        return self._do_freezes(conn, req)

    def _do_freezes(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        role, team_id = req.caller
        dep = body["deployment_id"]
        row = self.state.deployment(conn, dep)
        if row is None:
            raise NotFound("unknown deployment")
        if role == ROLE_TEAM and row["team_id"] != team_id:
            raise NotFound("unknown deployment")
        frm, until, day = body["from"], body["until"], body["day"]
        if frm < day:
            raise ValidationError("from must be at least day")
        if until < frm:
            raise ValidationError("until must be at least from")
        conn.execute(
            "INSERT INTO freezes(deployment_id, from_day, until_day, day) "
            "VALUES(?, ?, ?, ?)", (dep, frm, until, day),
        )
        self.state.bump_day(conn, day)
        return 201, {"freeze": {"deployment_id": dep, "from": frm,
                                "until": until, "day": day}}

    # ------------------------------------------------------------------
    # GET /summary
    # ------------------------------------------------------------------
    def summary(self, conn, req):
        as_of_s = req.query.get("as_of", [None])[0]
        known_s = req.query.get("known", [None])[0]
        as_of = None
        if as_of_s is not None:
            try:
                as_of = int(as_of_s)
            except (TypeError, ValueError):
                raise ValidationError("as_of must be an integer")
            if as_of < 0 or as_of > self.state.highest_day(conn):
                raise ValidationError("as_of out of range")
            self._check_as_of_floor(conn, as_of)
        known = None
        if known_s is not None:
            if as_of is None:
                raise ValidationError("known requires as_of")
            try:
                known = int(known_s)
            except (TypeError, ValueError):
                raise ValidationError("known must be an integer")
            if known < as_of or known > self.state.highest_day(conn):
                raise ValidationError("known out of range")
            sf = Store._meta_get(conn, "scan_floor")
            if sf is not None and known < int(sf):
                raise ValidationError("known out of range")
        day = as_of if as_of is not None else self.state.highest_day(conn)
        if known is not None:
            ks = self._known_state(conn, known)
            rows = self._exposures_known(conn, ks, day, day_read=day)
            open_count = len(rows)
            overdue = sum(1 for r in rows if r["overdue"])
            exploited_open = sum(1 for r in rows if r["exploited"])
            risk = sum(self._weight_known(conn, r, ks, day) for r in rows)
        else:
            rows = self.state.exposures_open_on(conn, day)
            open_count = len(rows)
            overdue = sum(1 for r in rows if r["overdue"])
            exploited_open = sum(1 for r in rows if r["exploited"])
            risk = sum(self.state.weight_of(conn, r, day) for r in rows)
        return 200, {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    def _weight_known(self, conn, row, ks, day):
        """Weight of a known-state exposure on `day`, using the known
        criticality (as of day) and accepted-until."""
        if row.get("accepted_until") is not None:
            return 0
        crit = self._known_criticality(conn, ks, row["deployment_id"], day)
        if crit is None:
            return 0
        adv = self._adv_from_row(next(
            a for a in ks["advisories"]
            if a["advisory_id"] == row["advisory_id"]))
        w = crit * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > row["fix_by"]:
            w *= 5
        return w

    def _known_criticality(self, conn, ks, dep_id, day):
        """The deployment's criticality as of `day` under the known state."""
        row = self.state.deployment(conn, dep_id)
        if row is None:
            return None
        base = row["criticality"]
        best = None
        for dv in ks["dep_versions"]:
            if dv["deployment_id"] == dep_id and dv["valid_from"] <= day:
                if best is None or dv["valid_from"] > best["valid_from"]:
                    best = dv
        if best is not None:
            return best["criticality"]
        return base

    # ------------------------------------------------------------------
    # GET /dashboard  (HTML, no token)
    # ------------------------------------------------------------------
    def dashboard(self, conn, req):
        return 200, {"__html__": DASHBOARD_HTML}

    # ------------------------------------------------------------------
    # GET /_test/fleet  (HTML, no token) — the dashboard's data source
    # ------------------------------------------------------------------
    def fleet(self, conn, req):
        eco = req.query.get("ecosystem", [None])[0]
        eco = check_ecosystem(eco) if eco is not None else None
        day = self.state.highest_day(conn)
        all_rows = self.state.exposures_open_on(conn, day)
        total = {
            "day": day,
            "open_exposures": len(all_rows),
            "overdue": sum(1 for r in all_rows if r["overdue"]),
            "exploited_open": sum(1 for r in all_rows if r["exploited"]),
            "risk": sum(self.state.weight_of(conn, r, day) for r in all_rows),
        }
        rows = [r for r in all_rows
                if eco is None or r["ecosystem"] == eco]
        rows_out = []
        for r in rows[:50]:
            if r["exploited"]:
                state = "exploited"
            elif r["overdue"]:
                state = "overdue"
            else:
                state = "open"
            rows_out.append({
                "deployment_id": r["deployment_id"],
                "advisory_id": r["advisory_id"],
                "ecosystem": r["ecosystem"],
                "package": r["package"],
                "version": r["version"],
                "fix_by": r["fix_by"],
                "state": state,
            })
        return 200, {"summary": total, "exposures": rows_out,
                     "ecosystem": eco}

    # ------------------------------------------------------------------
    # GET /_test/export
    # ------------------------------------------------------------------
    def export(self, conn, req):
        day = self.state.highest_day(conn)
        teams = [dict(r) for r in conn.execute(
            "SELECT team_id FROM teams").fetchall()]
        deployments = [dict(r) for r in conn.execute(
            "SELECT deployment_id, team_id, criticality, windows "
            "FROM deployments").fetchall()]
        for d in deployments:
            d["windows"] = json.loads(d["windows"])
        releases = [dict(r) for r in conn.execute(
            "SELECT ecosystem, package, version, day, requires "
            "FROM releases").fetchall()]
        for r in releases:
            r["requires"] = json.loads(r["requires"])
        advisories = [self._advisory_public(a["advisory_id"], conn)
                      for a in conn.execute(
                          "SELECT advisory_id FROM advisories").fetchall()]
        amendments = [dict(r) for r in conn.execute(
            "SELECT advisory_id, day, ranges, severity "
            "FROM advisory_amendments").fetchall()]
        for a in amendments:
            if a["ranges"] is not None:
                a["ranges"] = json.loads(a["ranges"])
        scans = [dict(r) for r in conn.execute(
            "SELECT deployment_id, day, packages FROM scans").fetchall()]
        for s in scans:
            pk = json.loads(s["packages"])
            s["packages"] = [
                {"ecosystem": e, "package": p, "version": v}
                for e, p, v in pk
            ]
        dep_versions = [dict(r) for r in conn.execute(
            "SELECT deployment_id, valid_from, criticality, windows "
            "FROM dep_versions").fetchall()]
        for dv in dep_versions:
            dv["windows"] = json.loads(dv["windows"])
        current_tokens = [dict(r) for r in conn.execute(
            "SELECT role, team_id, token FROM current_token").fetchall()]
        token_hist = [dict(r) for r in conn.execute(
            "SELECT token, role, team_id FROM token_hist").fetchall()]
        idem = [dict(r) for r in conn.execute(
            "SELECT scope, key, path, body, status, resp FROM idem").fetchall()]
        for i in idem:
            i["body"] = json.loads(i["body"]) if i["body"] else None
            i["resp"] = json.loads(i["resp"]) if i["resp"] else None
        plans = [dict(r) for r in conn.execute(
            "SELECT day, slots, upgrades FROM plans").fetchall()]
        for p in plans:
            p["upgrades"] = json.loads(p["upgrades"])
        yanks = [dict(r) for r in conn.execute(
            "SELECT ecosystem, package, version, day FROM yanks").fetchall()]
        freezes = [dict(r) for r in conn.execute(
            "SELECT deployment_id, from_day, until_day, day FROM freezes").fetchall()]
        acceptances = [dict(r) for r in conn.execute(
            "SELECT deployment_id, advisory_id, from_day, until_day, day "
            "FROM acceptances").fetchall()]
        exposures = [dict(r) for r in conn.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, version, "
            "opened_day, closed_day, fix_by FROM exposures").fetchall()]
        doc = {
            "format": "exposure-state",
            "version": 4,
            "highest_day": day,
            "teams": teams,
            "deployments": deployments,
            "releases": releases,
            "advisories": advisories,
            "amendments": amendments,
            "scans": scans,
            "dep_versions": dep_versions,
            "current_tokens": current_tokens,
            "token_hist": token_hist,
            "idem": idem,
            "plans": plans,
            "yanks": yanks,
            "freezes": freezes,
            "acceptances": acceptances,
            "exposures": exposures,
        }
        return 200, doc

    # ------------------------------------------------------------------
    # Import document shape validation (D5: malformed doc -> 422, not 500)
    # ------------------------------------------------------------------
    def _validate_import_doc(self, doc, v3, yanks, freezes):
        """Validate the structural shape of an import document before any
        write, so a malformed doc is 422 and changes nothing."""
        # highest_day
        as_int(doc["highest_day"], "highest_day", 0)
        # teams
        if not isinstance(doc["teams"], list):
            raise ValidationError("teams must be a list")
        for t in doc["teams"]:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id"}:
                raise ValidationError("invalid team in import")
            check_id(t["team_id"], "team_id")
        # deployments
        if not isinstance(doc["deployments"], list):
            raise ValidationError("deployments must be a list")
        for d in doc["deployments"]:
            if not isinstance(d, dict) or set(d.keys()) != {
                    "deployment_id", "team_id", "criticality", "windows"}:
                raise ValidationError("invalid deployment in import")
            check_id(d["deployment_id"], "deployment_id")
            check_id(d["team_id"], "team_id")
            as_int(d["criticality"], "criticality", 1, 5)
            windows_from(d["windows"])
        # releases
        if not isinstance(doc["releases"], list):
            raise ValidationError("releases must be a list")
        for r in doc["releases"]:
            if not isinstance(r, dict):
                raise ValidationError("invalid release in import")
            if "package" not in r or "version" not in r or "day" not in r:
                raise ValidationError("release missing required field")
            eco = check_ecosystem(r.get("ecosystem"))
            check_package_name(r["package"])
            parse_version(eco, r["version"])
            as_int(r["day"], "day", 0)
            if "requires" in r:
                if not v3:
                    # A stage-2 (v2) doc's releases require nothing, so a
                    # requires key on a v2/v1 release is a foreign
                    # document: 422, state unchanged (D-S3-1).
                    raise ValidationError(
                        "import release must not carry requires")
                else:
                    # A v3 release's requires must be a well-formed list
                    # for its ecosystem.
                    parsed = parse_requires(
                        r["requires"], eco, r["package"])
                    if len(parsed) != len(set(
                            x["package"] for x in parsed)):
                        raise ValidationError(
                            "duplicate requirement in import release")
        # advisories
        if not isinstance(doc["advisories"], list):
            raise ValidationError("advisories must be a list")
        for a in doc["advisories"]:
            if not isinstance(a, dict):
                raise ValidationError("invalid advisory in import")
            for k in ("advisory_id", "package", "ranges", "severity",
                      "likelihood", "published_day", "exploited_day"):
                if k not in a:
                    raise ValidationError(
                        "advisory missing required field: %s" % k)
            eco = check_ecosystem(a.get("ecosystem"))
            check_id(a["advisory_id"], "advisory_id")
            check_package_name(a["package"])
            parse_ranges(a["ranges"], eco)
            as_int(a["severity"], "severity", 0, 100)
            as_int(a["likelihood"], "likelihood", 0, 1000)
            as_int(a["published_day"], "published_day", 0)
            # exploited_day may be null
            if a["exploited_day"] is not None:
                as_int(a["exploited_day"], "exploited_day", 0)
            # amended_day / withdrawn_day may be null (v4)
            if a.get("amended_day") is not None:
                as_int(a["amended_day"], "amended_day", 0)
            if a.get("withdrawn_day") is not None:
                as_int(a["withdrawn_day"], "withdrawn_day", 0)
        # scans: entries must be objects with package/version (D5)
        if not isinstance(doc["scans"], list):
            raise ValidationError("scans must be a list")
        for s in doc["scans"]:
            if not isinstance(s, dict):
                raise ValidationError("invalid scan in import")
            for k in ("deployment_id", "day", "packages"):
                if k not in s:
                    raise ValidationError(
                        "scan missing required field: %s" % k)
            check_id(s["deployment_id"], "deployment_id")
            as_int(s["day"], "day", 0)
            if not isinstance(s["packages"], list):
                raise ValidationError("scan packages must be a list")
            for p in s["packages"]:
                if not isinstance(p, dict) or set(p.keys()) not in (
                        {"package", "version"},
                        {"ecosystem", "package", "version"}):
                    raise ValidationError("invalid package entry in import")
                eco = check_ecosystem(p.get("ecosystem"))
                check_package_name(p["package"])
                parse_version(eco, p["version"])
        # dep_versions
        if not isinstance(doc["dep_versions"], list):
            raise ValidationError("dep_versions must be a list")
        for dv in doc["dep_versions"]:
            if not isinstance(dv, dict) or set(dv.keys()) != {
                    "deployment_id", "valid_from", "criticality", "windows"}:
                raise ValidationError("invalid dep_version in import")
            check_id(dv["deployment_id"], "deployment_id")
            as_int(dv["valid_from"], "valid_from", 0)
            as_int(dv["criticality"], "criticality", 1, 5)
            windows_from(dv["windows"])
        # current_tokens
        if not isinstance(doc["current_tokens"], list):
            raise ValidationError("current_tokens must be a list")
        seen_tokens = set()
        seen_token_values = set()
        for ct in doc["current_tokens"]:
            if not isinstance(ct, dict) or set(ct.keys()) != {
                    "role", "team_id", "token"}:
                raise ValidationError("invalid current_token in import")
            if not isinstance(ct["token"], str) or not ct["token"]:
                raise ValidationError("token must be a non-empty string")
            # Duplicate (role, team_id) would violate the schema's UNIQUE
            # constraint; a duplicate token would make two rows claim the
            # same bearer. Both are 422, not a 500 mid-write.
            if (ct["role"], ct["team_id"]) in seen_tokens:
                raise ValidationError("duplicate current_token in import")
            seen_tokens.add((ct["role"], ct["team_id"]))
            if ct["token"] in seen_token_values:
                raise ValidationError("duplicate token in import")
            seen_token_values.add(ct["token"])
        # token_hist
        if not isinstance(doc["token_hist"], list):
            raise ValidationError("token_hist must be a list")
        seen_hist_tokens = set()
        for th in doc["token_hist"]:
            if not isinstance(th, dict) or set(th.keys()) != {
                    "token", "role", "team_id"}:
                raise ValidationError("invalid token_hist entry in import")
            if not isinstance(th["token"], str) or not th["token"]:
                raise ValidationError("token must be a non-empty string")
            # token_hist.token is PRIMARY KEY: a duplicate is 422, not a
            # 500 mid-write.
            if th["token"] in seen_hist_tokens:
                raise ValidationError("duplicate token in import")
            seen_hist_tokens.add(th["token"])
        # idem
        if not isinstance(doc["idem"], list):
            raise ValidationError("idem must be a list")
        for i in doc["idem"]:
            if not isinstance(i, dict) or set(i.keys()) != {
                    "scope", "key", "path", "body", "status", "resp"}:
                raise ValidationError("invalid idem entry in import")
        # plans
        if not isinstance(doc["plans"], list):
            raise ValidationError("plans must be a list")
        for p in doc["plans"]:
            if not isinstance(p, dict) or set(p.keys()) != {
                    "day", "slots", "upgrades"}:
                raise ValidationError("invalid plan in import")
            as_int(p["day"], "day", 0)
            as_int(p["slots"], "slots", 0, 1000)
        # yanks (v2 only)
        for y in yanks:
            if not isinstance(y, dict):
                raise ValidationError("invalid yank in import")
            for k in ("package", "version", "day"):
                if k not in y:
                    raise ValidationError(
                        "yank missing required field: %s" % k)
            eco = check_ecosystem(y.get("ecosystem"))
            check_package_name(y["package"])
            parse_version(eco, y["version"])
            as_int(y["day"], "day", 0)
        # freezes (v2 only)
        for f in freezes:
            if not isinstance(f, dict) or set(f.keys()) != {
                    "deployment_id", "from_day", "until_day", "day"}:
                raise ValidationError("invalid freeze in import")
            check_id(f["deployment_id"], "deployment_id")
            as_int(f["from_day"], "from_day", 0)
            as_int(f["until_day"], "until_day", 0)
            as_int(f["day"], "day", 0)
        # exposures
        if not isinstance(doc["exposures"], list):
            raise ValidationError("exposures must be a list")
        for e in doc["exposures"]:
            if not isinstance(e, dict):
                raise ValidationError("invalid exposure in import")
            for k in ("deployment_id", "advisory_id", "package",
                      "version", "opened_day", "closed_day", "fix_by"):
                if k not in e:
                    raise ValidationError(
                        "exposure missing required field: %s" % k)
            check_id(e["deployment_id"], "deployment_id")
            check_id(e["advisory_id"], "advisory_id")
            eco = check_ecosystem(e.get("ecosystem"))
            check_package_name(e["package"])
            as_int(e["opened_day"], "opened_day", 0)
            if e["closed_day"] is not None:
                as_int(e["closed_day"], "closed_day", 0)
        # amendments (v4)
        if "amendments" in doc and not isinstance(doc["amendments"], list):
            raise ValidationError("amendments must be a list")
        for am in doc.get("amendments", []):
            if not isinstance(am, dict):
                raise ValidationError("invalid amendment in import")
            for k in ("advisory_id", "day"):
                if k not in am:
                    raise ValidationError(
                        "amendment missing required field: %s" % k)
            check_id(am["advisory_id"], "advisory_id")
            as_int(am["day"], "day", 0)
            if am.get("ranges") is not None:
                eco = "plain"  # validated against advisory in the handler
                if not isinstance(am["ranges"], list):
                    raise ValidationError("amendment ranges must be a list")
            if am.get("severity") is not None:
                as_int(am["severity"], "severity", 0, 100)
        # acceptances (v4)
        if "acceptances" in doc and not isinstance(doc["acceptances"], list):
            raise ValidationError("acceptances must be a list")
        for ac in doc.get("acceptances", []):
            if not isinstance(ac, dict):
                raise ValidationError("invalid acceptance in import")
            for k in ("deployment_id", "advisory_id", "from_day",
                      "until_day", "day"):
                if k not in ac:
                    raise ValidationError(
                        "acceptance missing required field: %s" % k)
            check_id(ac["deployment_id"], "deployment_id")
            check_id(ac["advisory_id"], "advisory_id")
            as_int(ac["from_day"], "from_day", 0)
            as_int(ac["until_day"], "until_day", 0)
            as_int(ac["day"], "day", 0)

    # ------------------------------------------------------------------
    # POST /_test/import
    # ------------------------------------------------------------------
    def import_state(self, conn, req):
        doc = req.body
        if not isinstance(doc, dict) or doc.get("format") != "exposure-state" \
                or doc.get("version") not in (1, 2, 3, 4):
            raise ValidationError("unknown document")
        required = {
            "highest_day", "teams", "deployments", "releases", "advisories",
            "scans", "dep_versions", "current_tokens", "token_hist", "idem",
            "plans", "exposures",
        }
        if not required.issubset(doc.keys()):
            raise ValidationError("missing fields")
        doc_ver = doc.get("version")
        v2 = doc_ver == 2
        v3 = doc_ver == 3
        v4 = doc_ver == 4
        yanks = doc.get("yanks", []) if (v2 or v3 or v4) else []
        freezes = doc.get("freezes", []) if (v2 or v3 or v4) else []
        self._validate_import_doc(doc, v3 or v4, yanks, freezes)
        # A stage-3 (v3) doc's advisories were never amended or withdrawn
        # and it has no acceptances; a stage-4 (v4) doc carries them.
        if v3:
            for a in doc["advisories"]:
                if a.get("amended_day") is not None or \
                        a.get("withdrawn_day") is not None:
                    raise ValidationError(
                        "v3 advisory must not be amended or withdrawn")
            if doc.get("amendments"):
                raise ValidationError("v3 doc must not carry amendments")
            if doc.get("acceptances"):
                raise ValidationError("v3 doc must not carry acceptances")
        # Strict shape: reject any top-level key the doc's version does not
        # define, so a shape-mismatched document is 422 instead of a 500
        # mid-write.
        allowed = {
            "format", "version", "highest_day", "teams", "deployments",
            "releases", "advisories", "scans", "dep_versions",
            "current_tokens", "token_hist", "idem", "plans", "exposures",
        }
        if v2 or v3 or v4:
            allowed |= {"yanks", "freezes"}
        if v4:
            allowed |= {"amendments", "acceptances"}
        extra = set(doc.keys()) - allowed
        if extra:
            raise ValidationError("unexpected field: %s" % sorted(extra)[0])
        with self.store.write(timeout_ms=10000) as w:
            self.state.wipe(w)
            Store._meta_set(w, "highest_day", doc["highest_day"])
            # After importing a stage-2 (v2) doc, as_of must be at least
            # the highest day the document records.
            if v2:
                Store._meta_set(w, "as_of_floor", doc["highest_day"])
            # After importing a stage-3 (v3) or stage-4 (v4) doc, scans
            # dated before the doc's highest day are stale_time and known
            # must be at least that day (both via the scan floor).
            if v3 or v4:
                Store._meta_set(w, "scan_floor", doc["highest_day"])
            for t in doc["teams"]:
                w.execute(
                    "INSERT INTO teams(team_id, created_day) VALUES(?, 0)",
                    (t["team_id"],),
                )
            for d in doc["deployments"]:
                w.execute(
                    "INSERT INTO deployments(deployment_id, team_id, "
                    "criticality, windows) VALUES(?, ?, ?, ?)",
                    (d["deployment_id"], d["team_id"], d["criticality"],
                     json.dumps(d["windows"])),
                )
            for r in doc["releases"]:
                reqs = r.get("requires", []) if (v3 or v4) else []
                w.execute(
                    "INSERT INTO releases(ecosystem, package, version, day, "
                    "requires) VALUES(?, ?, ?, ?, ?)",
                    (r.get("ecosystem", "plain"), r["package"], r["version"],
                     r["day"], json.dumps(reqs)),
                )
            for a in doc["advisories"]:
                w.execute(
                    "INSERT INTO advisories(advisory_id, ecosystem, package, "
                    "ranges, severity, likelihood, published_day, "
                    "exploited_day, amended_day, withdrawn_day) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (a["advisory_id"], a.get("ecosystem", "plain"),
                     a["package"], json.dumps(a["ranges"]), a["severity"],
                     a["likelihood"], a["published_day"], a["exploited_day"],
                     a.get("amended_day"), a.get("withdrawn_day")),
                )
            for am in doc.get("amendments", []):
                w.execute(
                    "INSERT INTO advisory_amendments(advisory_id, day, "
                    "ranges, severity) VALUES(?, ?, ?, ?)",
                    (am["advisory_id"], am["day"],
                     json.dumps(am["ranges"]) if am.get("ranges") is not None
                     else None,
                     am.get("severity")),
                )
            for s in doc["scans"]:
                pk = [[p.get("ecosystem", "plain"), p["package"],
                       p["version"]] for p in s["packages"]]
                w.execute(
                    "INSERT INTO scans(deployment_id, day, packages) "
                    "VALUES(?, ?, ?)",
                    (s["deployment_id"], s["day"], json.dumps(pk)),
                )
            for dv in doc["dep_versions"]:
                w.execute(
                    "INSERT INTO dep_versions(deployment_id, valid_from, "
                    "criticality, windows) VALUES(?, ?, ?, ?)",
                    (dv["deployment_id"], dv["valid_from"], dv["criticality"],
                     json.dumps(dv["windows"])),
                )
            for ct in doc["current_tokens"]:
                w.execute(
                    "INSERT INTO current_token(role, team_id, token) "
                    "VALUES(?, ?, ?)",
                    (ct["role"], ct["team_id"], ct["token"]),
                )
            for th in doc["token_hist"]:
                w.execute(
                    "INSERT INTO token_hist(token, role, team_id) "
                    "VALUES(?, ?, ?)",
                    (th["token"], th["role"], th["team_id"]),
                )
            for i in doc["idem"]:
                w.execute(
                    "INSERT INTO idem(scope, key, path, body, status, resp) "
                    "VALUES(?, ?, ?, ?, ?, ?)",
                    (i["scope"], i["key"], i["path"],
                     json.dumps(i["body"]) if i["body"] is not None else "",
                     i["status"],
                     json.dumps(i["resp"]) if i["resp"] is not None else ""),
                )
            for p in doc["plans"]:
                w.execute(
                    "INSERT INTO plans(day, slots, upgrades) VALUES(?, ?, ?)",
                    (p["day"], p["slots"], json.dumps(p["upgrades"])),
                )
            for y in yanks:
                w.execute(
                    "INSERT INTO yanks(ecosystem, package, version, day) "
                    "VALUES(?, ?, ?, ?)",
                    (y.get("ecosystem", "plain"), y["package"],
                     y["version"], y["day"]),
                )
            for f in freezes:
                w.execute(
                    "INSERT INTO freezes(deployment_id, from_day, until_day, "
                    "day) VALUES(?, ?, ?, ?)",
                    (f["deployment_id"], f["from_day"], f["until_day"],
                     f["day"]),
                )
            for ac in doc.get("acceptances", []):
                w.execute(
                    "INSERT INTO acceptances(deployment_id, advisory_id, "
                    "from_day, until_day, day) VALUES(?, ?, ?, ?, ?)",
                    (ac["deployment_id"], ac["advisory_id"],
                     ac["from_day"], ac["until_day"], ac["day"]),
                )
            for e in doc["exposures"]:
                w.execute(
                    "INSERT INTO exposures(deployment_id, advisory_id, "
                    "ecosystem, package, version, opened_day, closed_day, "
                    "fix_by) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (e["deployment_id"], e["advisory_id"],
                     e.get("ecosystem", "plain"), e["package"],
                     e["version"], e["opened_day"], e["closed_day"],
                     e["fix_by"]),
                )
            w.commit()
        return 204, None

    # ------------------------------------------------------------------
    # idempotency plumbing
    # ------------------------------------------------------------------
    def _run_idem(self, conn, req, fn):
        """Run fn(conn, req) and cache the result under the idempotency
        key if one was supplied. Raises Conflict for a reuse with a
        different body or path."""
        clean = req.path.split("?")[0]
        key = req.idem_key
        if key is None:
            return fn(conn, req)
        scope = self._idem_scope(*req.caller)
        body_b = req.raw_body
        # Atomic claim: insert the idem record only if absent. The whole
        # request is one transaction, so the handler's writes and the idem
        # row commit or roll back together. Two concurrent requests with the
        # same key are serialized by the writer lock, and the second sees
        # the first's committed row.
        res = conn.execute(
            "INSERT INTO idem(scope, key, path, body) "
            "SELECT ?, ?, ?, ? WHERE NOT EXISTS "
            "(SELECT 1 FROM idem WHERE scope=? AND key=?)",
            (scope, key, clean, body_b, scope, key),
        )
        if res.rowcount == 0:
            row = self.state.idem_get(conn, scope, key)
            conn.rollback()
            if row["status"] is None:
                # In-progress in another request (should not happen under
                # serialization; treat as a busy retry).
                raise Conflict("idempotency_key_reuse")
            if row["path"] != clean or json.loads(row["body"]) != json.loads(body_b):
                raise Conflict("idempotency_key_reuse")
            return (
                row["status"],
                json.loads(row["resp"]) if row["resp"] else None,
            )
        status, result = fn(conn, req)
        conn.execute(
            "UPDATE idem SET status=?, resp=? WHERE scope=? AND key=?",
            (status, json.dumps(result) if result is not None else "",
             scope, key),
        )
        return (status, result)
