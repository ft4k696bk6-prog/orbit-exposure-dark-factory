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
    get_int,
    parse_ranges,
    parse_version,
    strict_obj,
    version_newer,
    windows_from,
    ranges_contain,
)
from .store import Store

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
            # (spec §5). Ops must NOT publish (feed-only) or scan
            # (scanner-only).
            if clean == "/releases" or clean == "/advisories" \
                    or (clean.startswith("/advisories/")
                        and clean.endswith("/exploited")) \
                    or (clean.startswith("/deployments/")
                        and clean.endswith("/scans")):
                return False
            return True
        if role == ROLE_FEED:
            return path in ("/releases", "/advisories") or (
                path.startswith("/advisories/") and path.endswith("/exploited")
            )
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
            return False
        return False

    def _validate_body(self, method, path, body):
        clean = path.split("?")[0]
        if clean == "/releases":
            self._check_releases(body)
        elif clean == "/advisories":
            self._check_advisories(body)
        elif clean.startswith("/advisories/") and clean.endswith("/exploited"):
            self._check_only(body, {"day"})
        elif clean.startswith("/deployments/") and clean.endswith("/scans"):
            self._check_scans(body)
        elif clean.startswith("/deployments/") and clean.endswith("/changes"):
            self._check_changes(body)
        elif clean == "/tokens":
            self._check_tokens(body)
        elif clean == "/plans":
            self._check_plans(body)

    def _check_only(self, body, fields):
        strict_obj(body, fields)
        get_int(body, "day", 0, required=True)

    def _check_releases(self, body):
        strict_obj(body, {"package", "version", "day"})
        for f in ("package", "version", "day"):
            if f not in body:
                raise ValidationError("missing field: %s" % f)
        check_package_name(body["package"])
        parse_version(body["version"])
        get_int(body, "day", 0, required=True)

    def _check_advisories(self, body):
        strict_obj(body, {"advisory_id", "package", "ranges", "severity",
                          "likelihood", "day"})
        for f in ("advisory_id", "package", "ranges", "severity", "likelihood", "day"):
            if f not in body:
                raise ValidationError("missing field: %s" % f)
        check_id(body["advisory_id"], "advisory_id")
        check_package_name(body["package"])
        parse_ranges(body["ranges"])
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
            if not isinstance(p, dict) or set(p.keys()) != {"package", "version"}:
                raise ValidationError("invalid package entry")
            check_package_name(p["package"])
            parse_version(p["version"])
            if p["package"] in seen:
                raise ValidationError("duplicate package")
            seen.add(p["package"])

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
        if clean.startswith("/deployments/") and clean.endswith("/scans"):
            return "scans"
        if clean.startswith("/deployments/") and clean.endswith("/changes"):
            return "changes"
        if clean == "/tokens":
            return "tokens"
        if clean == "/plans":
            return "plans"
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
        package, version, day = body["package"], body["version"], body["day"]
        if self.state.release_exists(conn, package, version):
            raise Conflict("already_released")
        conn.execute(
            "INSERT INTO releases(package, version, day) VALUES(?, ?, ?)",
            (package, version, day),
        )
        self.state.bump_day(conn, day)
        return 201, {"release": {"package": package, "version": version, "day": day}}

    # ------------------------------------------------------------------
    # POST /advisories
    # ------------------------------------------------------------------
    def advisories(self, conn, req):
        return self._do_advisories(conn, req)

    def _do_advisories(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        aid = body["advisory_id"]
        if self.state.advisory(conn, aid) is not None:
            raise Conflict("already_exists")
        ranges = parse_ranges(body["ranges"])
        # Serialize ranges back to strings for storage.
        stored = []
        for r in ranges:
            stored.append({
                "introduced": (".".join(map(str, r["introduced"]))
                               if r["introduced"] is not None else None),
                "fixed": (".".join(map(str, r["fixed"]))
                          if r["fixed"] is not None else None),
            })
        day = body["day"]
        conn.execute(
            "INSERT INTO advisories(advisory_id, package, ranges, severity, "
            "likelihood, published_day, exploited_day) "
            "VALUES(?, ?, ?, ?, ?, ?, NULL)",
            (aid, body["package"], json.dumps(stored), body["severity"],
             body["likelihood"], day),
        )
        self.state.bump_day(conn, day)
        # Publication may open exposures for deployments already running an
        # inside version.
        self._publication_may_open(conn, aid, day)
        return 201, {"advisory": self._advisory_public(aid, conn)}

    def _publication_may_open(self, conn, advisory_id, day):
        adv = self.state.advisory(conn, advisory_id)
        for d in self.state.all_deployments(conn):
            pkgs, _last = self.state.current_packages(conn, d["deployment_id"])
            for p, v in pkgs:
                if p == adv["package"] and ranges_contain(v, adv["ranges"]):
                    self.state._ensure_open(conn, d["deployment_id"], adv, day)

    def _advisory_public(self, advisory_id, conn):
        a = self.state.advisory(conn, advisory_id)
        return {
            "advisory_id": a["advisory_id"],
            "package": a["package"],
            "ranges": [
                {
                    "introduced": (".".join(map(str, r["introduced"]))
                                   if r["introduced"] is not None else None),
                    "fixed": (".".join(map(str, r["fixed"]))
                              if r["fixed"] is not None else None),
                }
                for r in a["ranges"]
            ],
            "severity": a["severity"],
            "likelihood": a["likelihood"],
            "published_day": a["published_day"],
            "exploited_day": a["exploited_day"],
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
        if a["exploited_day"] is not None:
            raise Conflict("already_exploited")
        day = body["day"]
        conn.execute(
            "UPDATE advisories SET exploited_day=? WHERE advisory_id=?",
            (day, aid),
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
    # POST /deployments/{id}/scans
    # ------------------------------------------------------------------
    def scans(self, conn, req):
        return self._do_scans(conn, req)

    def _do_scans(self, conn, req):
        body = req.body
        self._check_stale(conn, body)
        dep = req.path_ids["deployment_id"]
        day = body["day"]
        pkgs = body["packages"]
        # Validate all packages are released.
        for p in pkgs:
            if not self.state.release_exists(conn, p["package"], p["version"]):
                raise Conflict("unknown_release")
        # A later scan of the same day replaces the earlier one (spec §8:
        # a scan "replaces everything the deployment runs"), so upsert on
        # (deployment_id, day). Concurrent same-day scans are serialized by
        # the single writer transaction; whichever commits last wins, and
        # none of them can raise an integrity error (spec §1/§2).
        conn.execute(
            "INSERT INTO scans(deployment_id, day, packages) VALUES(?, ?, ?) "
            "ON CONFLICT(deployment_id, day) DO UPDATE SET packages=excluded.packages",
            (dep, day,
             json.dumps([[p["package"], p["version"]] for p in pkgs])),
        )
        self.state.bump_day(conn, day)
        self.state.recompute_exposures(conn, dep, day)
        return 200, {"deployment": self._deployment_public(conn, dep)}

    def _deployment_public(self, conn, deployment_id):
        row = self.state.deployment(conn, deployment_id)
        pkgs, last_scan = self.state.current_packages(conn, deployment_id)
        return {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": row["criticality"],
            "windows": json.loads(row["windows"]),
            "packages": [{"package": p, "version": ".".join(map(str, v))}
                         for p, v in pkgs],
            "last_scan_day": last_scan,
        }

    # ------------------------------------------------------------------
    # GET /deployments/{id}
    # ------------------------------------------------------------------
    def deployment_get(self, conn, req):
        dep = req.path_ids["deployment_id"]
        return 200, {"deployment": self._deployment_public(conn, dep)}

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

        day = self.state.highest_day(conn)
        rows = self.state.exposures_open_on(conn, day)
        if role == ROLE_TEAM:
            rows = [r for r in rows
                    if self.state.deployment_team(conn, r["deployment_id"]) == team_id]
        if dep_filter is not None:
            rows = [r for r in rows if r["deployment_id"] == dep_filter]
        if after_key is not None:
            rows = [r for r in rows
                    if (r["deployment_id"], r["advisory_id"]) > after_key]

        page = rows[:limit]
        has_more = len(rows) > limit
        out = []
        for r in page:
            out.append({
                "deployment_id": r["deployment_id"],
                "advisory_id": r["advisory_id"],
                "package": r["package"],
                "version": r["version"],
                "opened_day": r["opened_day"],
                "fix_by": r["fix_by"],
                "exploited": r["exploited"],
                "overdue": r["overdue"],
            })
        return 200, {"exposures": out, "has_more": has_more}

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
        """Spec §14 policy. Returns list of
        {"deployment_id", "package", "version"} in selection order."""
        if slots == 0:
            return []
        day_mod = day % 7
        candidates = []  # (rank, dep_id, adv_id, upgrade_version)
        for d in self.state.all_deployments(conn):
            dep_id = d["deployment_id"]
            windows = json.loads(d["windows"])
            if day_mod not in windows:
                continue
            pkgs, _last = self.state.current_packages(conn, dep_id)
            for p, v in pkgs:
                advs = [a for a in self.state.all_advisories(conn)
                        if a["package"] == p]
                for adv in advs:
                    if not ranges_contain(v, adv["ranges"]):
                        continue
                    row = self.state.open_exposure_row(conn, dep_id,
                                                       adv["advisory_id"], day)
                    if row is None:
                        continue
                    # Find the oldest released version newer than v that
                    # lies outside every range of this advisory.
                    target = self._pick_upgrade_version(conn, adv, v)
                    if target is None:
                        continue
                    weight = self.state.weight_of(conn, row, day)
                    candidates.append((
                        -weight, dep_id, adv["advisory_id"],
                        target, dep_id, p,
                    ))
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))
        taken = set()
        upgrades = []
        for neg_w, dep_id, adv_id, target, _dep2, p in candidates:
            if len(upgrades) >= slots:
                break
            if (dep_id, p) in taken:
                continue
            taken.add((dep_id, p))
            upgrades.append({
                "deployment_id": dep_id,
                "package": p,
                "version": ".".join(map(str, target)),
            })
        return upgrades

    def _pick_upgrade_version(self, conn, adv, running_version):
        newer = self.state.newer_releases(conn, adv["package"], running_version)
        for vstr, vtuple in newer:
            if not ranges_contain(vtuple, adv["ranges"]):
                return vtuple
        return None

    # ------------------------------------------------------------------
    # GET /summary
    # ------------------------------------------------------------------
    def summary(self, conn, req):
        day = self.state.highest_day(conn)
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
            "SELECT package, version, day FROM releases").fetchall()]
        advisories = [self._advisory_public(a["advisory_id"], conn)
                      for a in conn.execute(
                          "SELECT advisory_id FROM advisories").fetchall()]
        scans = [dict(r) for r in conn.execute(
            "SELECT deployment_id, day, packages FROM scans").fetchall()]
        for s in scans:
            s["packages"] = json.loads(s["packages"])
            s["packages"] = [
                {"package": p, "version": v} for p, v in s["packages"]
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
        exposures = [dict(r) for r in conn.execute(
            "SELECT deployment_id, advisory_id, package, version, "
            "opened_day, closed_day, fix_by FROM exposures").fetchall()]
        doc = {
            "format": "exposure-state",
            "version": 1,
            "highest_day": day,
            "teams": teams,
            "deployments": deployments,
            "releases": releases,
            "advisories": advisories,
            "scans": scans,
            "dep_versions": dep_versions,
            "current_tokens": current_tokens,
            "token_hist": token_hist,
            "idem": idem,
            "plans": plans,
            "exposures": exposures,
        }
        return 200, doc

    # ------------------------------------------------------------------
    # POST /_test/import
    # ------------------------------------------------------------------
    def import_state(self, conn, req):
        doc = req.body
        if not isinstance(doc, dict) or doc.get("format") != "exposure-state" \
                or doc.get("version") != 1:
            raise ValidationError("unknown document")
        required = {
            "highest_day", "teams", "deployments", "releases", "advisories",
            "scans", "dep_versions", "current_tokens", "token_hist", "idem",
            "plans", "exposures",
        }
        if not required.issubset(doc.keys()):
            raise ValidationError("missing fields")
        with self.store.write(timeout_ms=10000) as w:
            self.state.wipe(w)
            Store._meta_set(w, "highest_day", doc["highest_day"])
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
                w.execute(
                    "INSERT INTO releases(package, version, day) "
                    "VALUES(?, ?, ?)",
                    (r["package"], r["version"], r["day"]),
                )
            for a in doc["advisories"]:
                stored = [
                    {
                        "introduced": rr["introduced"],
                        "fixed": rr["fixed"],
                    }
                    for rr in a["ranges"]
                ]
                w.execute(
                    "INSERT INTO advisories(advisory_id, package, ranges, "
                    "severity, likelihood, published_day, exploited_day) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (a["advisory_id"], a["package"], json.dumps(stored),
                     a["severity"], a["likelihood"], a["published_day"],
                     a["exploited_day"]),
                )
            for s in doc["scans"]:
                w.execute(
                    "INSERT INTO scans(deployment_id, day, packages) "
                    "VALUES(?, ?, ?)",
                    (s["deployment_id"], s["day"],
                     json.dumps([[p["package"], p["version"]]
                                 for p in s["packages"]])),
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
            for e in doc["exposures"]:
                w.execute(
                    "INSERT INTO exposures(deployment_id, advisory_id, "
                    "package, version, opened_day, closed_day, fix_by) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?)",
                    (e["deployment_id"], e["advisory_id"], e["package"],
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
