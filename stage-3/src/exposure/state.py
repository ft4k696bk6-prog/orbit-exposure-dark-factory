"""Domain model and state machine for the Exposure service.

Everything here operates on a SQLite connection inside a transaction. All
parsing/validation helpers raise ``ValidationError`` (422), ``NotFound``
(404) and ``Conflict`` (409) which the HTTP layer turns into responses.
"""

import json
import re

from .store import Store

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")

ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def check_ecosystem(value):
    """Validate an optional ecosystem field: absent/None = plain; must be
    one of the four ecosystems or 422."""
    if value is None:
        return "plain"
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise ValidationError("invalid ecosystem")
    return value


class ValidationError(Exception):
    """422 validation_failed."""

    def __init__(self, message="validation_failed"):
        super().__init__(message)
        self.message = message


class NotFound(Exception):
    """404 not_found."""

    def __init__(self, message="not_found"):
        super().__init__(message)
        self.message = message


class Conflict(Exception):
    """409 <code>."""

    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


# --------------------------------------------------------------------------
# Versions, ranges, names (ecosystem-aware, spec stage-2)
# --------------------------------------------------------------------------

def parse_version(eco, text):
    """Return the comparable key for ``text`` in ecosystem ``eco``, or
    raise ValidationError."""
    from .versions import parse_version as _pv
    return _pv(eco, text)


def version_newer(a, b):
    """True if key a is newer than key b (same ecosystem)."""
    from .versions import compare
    return compare(a, b) == 1


def version_same(a, b):
    from .versions import compare
    return compare(a, b) == 0


def version_cmp(a, b):
    from .versions import compare
    return compare(a, b)


def range_inside(version, introduced, fixed):
    """version/introduced/fixed are keys or None (same ecosystem). v is
    inside when v >= introduced (or introduced null) and v < fixed (or
    fixed null)."""
    if introduced is not None and version_newer(introduced, version):
        # introduced > version -> version < introduced -> outside
        return False
    if fixed is not None:
        # outside when version >= fixed, i.e. version is NOT older than fixed
        if not version_newer(fixed, version):
            return False
    return True


def check_package_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValidationError("invalid package name")
    return name


def check_id(value, field):
    if not isinstance(value, str) or not ID_RE.match(value):
        raise ValidationError("invalid %s" % field)
    return value


def parse_ranges(raw, eco):
    """Validate and normalize an advisory ranges list in ecosystem ``eco``.
    Returns list of {"introduced": key|None, "fixed": key|None}."""
    if not isinstance(raw, list) or not (1 <= len(raw) <= 10):
        raise ValidationError("ranges must hold 1 to 10 ranges")
    out = []
    for r in raw:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            raise ValidationError("invalid range")
        parsed = {}
        for field in ("introduced", "fixed"):
            val = r[field]
            if val is None:
                parsed[field] = None
            else:
                parsed[field] = parse_version(eco, val)
        if parsed["introduced"] is not None and parsed["fixed"] is not None:
            if not version_newer(parsed["fixed"], parsed["introduced"]):
                raise ValidationError("introduced must be older than fixed")
        out.append(parsed)
    return out


def ranges_contain(version, ranges):
    return any(range_inside(version, r["introduced"], r["fixed"])
               for r in ranges)


# --------------------------------------------------------------------------
# JSON body validation helpers
# --------------------------------------------------------------------------

def as_int(value, field, lo=None, hi=None, allow_null=False):
    if allow_null and value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("invalid %s" % field)
    if lo is not None and value < lo:
        raise ValidationError("%s out of range" % field)
    if hi is not None and value > hi:
        raise ValidationError("%s out of range" % field)
    return value


def strict_obj(obj, fields, allow_extra=False):
    """obj must be a JSON object whose keys are a subset (or exactly) the
    named fields."""
    if not isinstance(obj, dict):
        raise ValidationError("body must be an object")
    if allow_extra:
        return obj
    extra = set(obj.keys()) - set(fields)
    if extra:
        raise ValidationError("unexpected field: %s" % sorted(extra)[0])
    return obj


def get_int(body, field, lo=None, hi=None, required=True, allow_null=False):
    if field not in body:
        if required and not allow_null:
            raise ValidationError("missing field: %s" % field)
        return None
    return as_int(body[field], field, lo, hi, allow_null=allow_null)


def windows_from(w):
    if not isinstance(w, list) or not w:
        raise ValidationError("windows must be a non-empty list")
    for x in w:
        as_int(x, "windows item", 0, 6)
    if len(set(w)) != len(w):
        raise ValidationError("windows must be distinct")
    return list(w)


def parse_requires(raw, eco, own_package):
    """Validate a release's requires list. Returns the list as stored:
    [{"package": str, "introduced": key|None, "fixed": key|None}]."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 10:
        raise ValidationError("requires must be a list of at most 10")
    out = []
    seen = set()
    for r in raw:
        if not isinstance(r, dict) or set(r.keys()) != {"package", "range"}:
            raise ValidationError("invalid requirement")
        pkg = r["package"]
        if not isinstance(pkg, str) or not NAME_RE.match(pkg):
            raise ValidationError("invalid requirement package")
        if pkg == own_package:
            raise ValidationError("requirement may not name the release's own package")
        if pkg in seen:
            raise ValidationError("duplicate requirement package")
        seen.add(pkg)
        rng = r["range"]
        if not isinstance(rng, dict) or set(rng.keys()) != {"introduced", "fixed"}:
            raise ValidationError("invalid requirement range")
        parsed = {}
        for field in ("introduced", "fixed"):
            val = rng[field]
            if val is None:
                parsed[field] = None
            else:
                parsed[field] = parse_version(eco, val)
        if parsed["introduced"] is not None and parsed["fixed"] is not None:
            if not version_newer(parsed["fixed"], parsed["introduced"]):
                raise ValidationError("requirement introduced must be older than fixed")
        out.append({"package": pkg, "introduced": parsed["introduced"],
                    "fixed": parsed["fixed"]})
    return out


def v_text_for(eco, package, version_key, conn, deployment_id):
    """Recover the stored version text for (eco, package) from the
    deployment's latest scan, or the canonical text of the key."""
    row = conn.execute(
        "SELECT packages FROM scans WHERE deployment_id=? "
        "ORDER BY day DESC LIMIT 1", (deployment_id,)
    ).fetchone()
    if row is not None:
        for e, p, vtext in json.loads(row["packages"]):
            if e == eco and p == package:
                return vtext
    # Fall back to a canonical text (best effort).
    return "0.0.0"


def requires_hold(requires, running):
    """True when every requirement in ``requires`` holds: the deployment
    runs the required package at a version inside the requirement's range.
    ``requires`` is a parsed list; ``running`` maps (eco, package) -> key."""
    for r in requires:
        v = running.get((None, r["package"]))  # same ecosystem
        if v is None:
            return False
        if not range_inside(v, r["introduced"], r["fixed"]):
            return False
    return True


# --------------------------------------------------------------------------
# State helpers
# --------------------------------------------------------------------------

class State:
    """Reads and writes over a connection. All list-reading helpers are
    used inside a transaction, so the snapshot is consistent."""

    def __init__(self, store):
        self.store = store

    # -- days -------------------------------------------------------------
    def highest_day(self, conn):
        row = conn.execute("SELECT value FROM meta WHERE key='highest_day'").fetchone()
        return int(row["value"]) if row else 0

    def bump_day(self, conn, day):
        cur = self.highest_day(conn)
        if day > cur:
            Store._meta_set(conn, "highest_day", day)

    # -- teams / deployments ----------------------------------------------
    def team_exists(self, conn, team_id):
        return conn.execute(
            "SELECT 1 FROM teams WHERE team_id=?", (team_id,)
        ).fetchone() is not None

    def deployment(self, conn, deployment_id):
        return conn.execute(
            "SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)
        ).fetchone()

    def deployment_team(self, conn, deployment_id):
        row = self.deployment(conn, deployment_id)
        return row["team_id"] if row else None

    def all_deployments(self, conn, team_id=None):
        if team_id is None:
            rows = conn.execute("SELECT * FROM deployments").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM deployments WHERE team_id=?", (team_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def criticality_at(self, conn, deployment_id, day):
        row = conn.execute(
            "SELECT criticality, windows FROM dep_versions "
            "WHERE deployment_id=? AND valid_from<=? "
            "ORDER BY valid_from DESC LIMIT 1",
            (deployment_id, day),
        ).fetchone()
        if row is None:
            base = self.deployment(conn, deployment_id)
            return (base["criticality"], json.loads(base["windows"])) if base else (None, None)
        return (row["criticality"], json.loads(row["windows"]))

    # -- releases -----------------------------------------------------------
    def release_exists(self, conn, eco, package, version):
        return conn.execute(
            "SELECT 1 FROM releases WHERE ecosystem=? AND package=? "
            "AND version=?", (eco, package, version)
        ).fetchone() is not None

    def release_requires(self, conn, eco, package, version):
        """Parsed requires for the release, or []. Each entry is
        {"package": str, "introduced": key|None, "fixed": key|None}."""
        row = conn.execute(
            "SELECT requires FROM releases WHERE ecosystem=? AND package=? "
            "AND version=?", (eco, package, version)
        ).fetchone()
        if row is None:
            return []
        raw = json.loads(row["requires"])
        out = []
        for r in raw:
            rng = r.get("range", {})
            out.append({
                "package": r["package"],
                "introduced": parse_version(eco, rng["introduced"])
                              if rng.get("introduced") is not None else None,
                "fixed": parse_version(eco, rng["fixed"])
                         if rng.get("fixed") is not None else None,
            })
        return out

    def release_requires_text(self, conn, eco, package, version):
        """The requires as stored (list of {"package", "range"}), for
        the release record."""
        row = conn.execute(
            "SELECT requires FROM releases WHERE ecosystem=? AND package=? "
            "AND version=?", (eco, package, version)
        ).fetchone()
        if row is None:
            return []
        return json.loads(row["requires"])

    def yanked(self, conn, eco, package, version):
        """True if the exact (eco, package, version) release is yanked."""
        return conn.execute(
            "SELECT 1 FROM yanks WHERE ecosystem=? AND package=? "
            "AND version=?", (eco, package, version)
        ).fetchone() is not None

    def newer_releases(self, conn, eco, package, version_key):
        """Released versions of (eco, package) strictly newer than
        ``version_key``, oldest first. Returns [(stored_text, key)]."""
        rows = conn.execute(
            "SELECT version FROM releases WHERE ecosystem=? AND package=?",
            (eco, package),
        ).fetchall()
        out = []
        for r in rows:
            k = parse_version(eco, r["version"])
            if version_newer(k, version_key):
                out.append((r["version"], k))
        out.sort(key=lambda t: t[1])
        return out

    # -- advisories ----------------------------------------------------------
    def advisory(self, conn, advisory_id):
        row = conn.execute(
            "SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)
        ).fetchone()
        if row is None:
            return None
        row = dict(row)
        row_raw_ranges = row["ranges"]
        row["ranges"] = json.loads(row_raw_ranges)
        eco = row["ecosystem"]
        parsed = []
        for r in row["ranges"]:
            parsed.append(
                {
                    "introduced": parse_version(eco, r["introduced"])
                    if r["introduced"] is not None else None,
                    "fixed": parse_version(eco, r["fixed"])
                    if r["fixed"] is not None else None,
                }
            )
        row["ranges"] = parsed
        row["ranges_text"] = json.loads(row_raw_ranges)
        return row

    def all_advisories(self, conn):
        return [self.advisory(conn, r["advisory_id"]) for r in conn.execute("SELECT * FROM advisories").fetchall()]

    # -- scans --------------------------------------------------------------
    def current_packages(self, conn, deployment_id, day=None):
        """Latest scan at or before ``day`` (or overall if ``day`` is
        None): list of (package, version_tuple) in package order, or [] if
        no scan. Returns (packages, last_scan_day) where last_scan_day is
        None before the first scan."""
        if day is None:
            row = conn.execute(
                "SELECT day, packages FROM scans WHERE deployment_id=? "
                "ORDER BY day DESC LIMIT 1",
                (deployment_id,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT day, packages FROM scans WHERE deployment_id=? "
                "AND day<=? ORDER BY day DESC LIMIT 1",
                (deployment_id, day),
            ).fetchone()
        if row is None:
            return [], None
        pkgs = [(e, p, parse_version(e, v))
                for e, p, v in json.loads(row["packages"])]
        pkgs.sort(key=lambda t: (t[0], t[1]))
        return pkgs, row["day"]

    def packages_as_of(self, conn, deployment_id, day):
        """Packages the deployment ran at the end of the given day."""
        return self.current_packages(conn, deployment_id, day=day)[0]

    # -- tokens --------------------------------------------------------------
    def current_token(self, conn, role, team_id=None):
        q = "SELECT * FROM current_token WHERE role=?"
        args = [role]
        if team_id is not None:
            q += " AND team_id=?"
            args.append(team_id)
        return conn.execute(q, args).fetchone()

    def token_lookup(self, conn, token):
        """Return (role, team_id) for a token, or None."""
        row = conn.execute(
            "SELECT role, team_id FROM token_hist WHERE token=?", (token,)
        ).fetchone()
        if row is None:
            return None
        cur = self.current_token(conn, row["role"], row["team_id"])
        if cur is not None and cur["token"] == token:
            return (row["role"], row["team_id"])
        return None

    def role_of_token(self, conn, token):
        found = self.token_lookup(conn, token)
        return found

    def known_token(self, conn, token):
        return conn.execute(
            "SELECT 1 FROM token_hist WHERE token=?", (token,)
        ).fetchone() is not None

    def caller_for(self, conn, token):
        """(role, team_id) of the caller for this token, or None."""
        row = conn.execute(
            "SELECT role, team_id FROM token_hist WHERE token=?", (token,)
        ).fetchone()
        if row is None:
            return None
        cur = self.current_token(conn, row["role"], row["team_id"])
        if cur is not None and cur["token"] == token:
            return (row["role"], row["team_id"])
        return None

    def tokens_of_caller(self, conn, role, team_id=None):
        q = "SELECT token FROM token_hist WHERE role=?"
        args = [role]
        if team_id is not None:
            q += " AND team_id=?"
            args.append(team_id)
        return [r["token"] for r in conn.execute(q, args).fetchall()]

    # -- exposures -----------------------------------------------------------
    def _exposure_version(self, conn, deployment_id, day, advisory):
        """Version (key) the deployment runs of the advisory's package on
        day `day`, or None if it does not run it."""
        for eco, package, v in self.packages_as_of(conn, deployment_id, day):
            if eco == advisory["ecosystem"] and package == advisory["package"]:
                return v
        return None

    def exposures_open_on(self, conn, day):
        """All exposures open on `day`: list of dicts (with parsed fields).
        `exploited` and `overdue` are computed relative to `day`."""
        out = []
        advisories = {a["advisory_id"]: a for a in self.all_advisories(conn)}
        rows = conn.execute(
            "SELECT * FROM exposures WHERE opened_day <= ? "
            "AND (closed_day IS NULL OR closed_day > ?) "
            "ORDER BY deployment_id, advisory_id",
            (day, day),
        ).fetchall()
        for row in rows:
            row = dict(row)
            adv = advisories.get(row["advisory_id"])
            if adv is None:
                continue
            row["advisory"] = adv
            row["exploited"] = (adv["exploited_day"] is not None
                                and adv["exploited_day"] <= day)
            row["overdue"] = day > row["fix_by"]
            out.append(row)
        out.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return out

    def weight_of(self, conn, row, day):
        crit, _windows = self.criticality_at(conn, row["deployment_id"], day)
        if crit is None:
            return 0
        adv = row["advisory"]
        w = crit * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > row["fix_by"]:
            w *= 5
        return w

    def open_exposure_row(self, conn, deployment_id, advisory_id, day=None):
        if day is None:
            row = conn.execute(
                "SELECT * FROM exposures WHERE deployment_id=? AND "
                "advisory_id=? AND closed_day IS NULL "
                "ORDER BY opened_day DESC LIMIT 1",
                (deployment_id, advisory_id),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM exposures WHERE deployment_id=? AND advisory_id=? "
                "AND (closed_day IS NULL OR closed_day > ?) AND opened_day <= ? "
                "ORDER BY opened_day DESC LIMIT 1",
                (deployment_id, advisory_id, day, day),
            ).fetchone()
        if row is None:
            return None
        row = dict(row)
        adv = self.advisory(conn, advisory_id)
        row["advisory"] = adv
        row["exploited"] = adv["exploited_day"] is not None
        row["overdue"] = self.highest_day(conn) > row["fix_by"]
        row["version_key"] = parse_version(row["ecosystem"], row["version"])
        return row

    def fix_by_for(self, severity, opened_day):
        if severity >= 90:
            return opened_day + 7
        if severity >= 70:
            return opened_day + 30
        if severity >= 40:
            return opened_day + 90
        return opened_day + 180

    def recompute_exposures(self, conn, deployment_id, trigger_day,
                            advisory_ids=None):
        """Update the exposure table for one deployment.

        Considers every advisory on a package the deployment currently runs
        (which may open or refresh an exposure) AND every advisory that has
        an exposure row for this deployment (which must be closed when the
        deployment stopped running that package or moved outside the ranges —
        spec §8: an empty scan means the deployment runs nothing, so rule 2
        stops holding and the exposure closes).
        """
        advisories = self.all_advisories(conn)
        pkgs, _last = self.current_packages(conn, deployment_id)
        pkg_set = {(e, p) for e, p, _ in pkgs}
        rows = conn.execute(
            "SELECT DISTINCT advisory_id FROM exposures WHERE deployment_id=?",
            (deployment_id,),
        ).fetchall()
        exposed = {r["advisory_id"] for r in rows}
        relevant = [
            a for a in advisories
            if ((a["ecosystem"], a["package"]) in pkg_set
                or a["advisory_id"] in exposed)
            and (advisory_ids is None or a["advisory_id"] in advisory_ids)
        ]
        for adv in relevant:
            self._recompute_one(conn, deployment_id, adv, trigger_day)

    def _recompute_one(self, conn, deployment_id, adv, trigger_day):
        """Maintain the exposure row for (deployment, advisory) given that
        something changed on or before trigger_day."""
        # Find the exposure state as of the last scan day.
        scans = conn.execute(
            "SELECT day FROM scans WHERE deployment_id=? AND day<=? "
            "ORDER BY day DESC LIMIT 1",
            (deployment_id, trigger_day),
        ).fetchone()
        if scans is None:
            # No scans: the deployment runs nothing.
            self._close_open_if_any(conn, deployment_id, adv["advisory_id"],
                                    trigger_day)
            return
        last_scan_day = scans["day"]
        inside = self._runs_inside(conn, deployment_id, adv, last_scan_day)
        # The exposure state can only have changed from last_scan_day to
        # trigger_day. Between those days nothing except advisory
        # publication can change "inside" (scans only land on their day).
        if inside:
            self._ensure_open(conn, deployment_id, adv, last_scan_day)
        else:
            # It may have opened and closed within (last_scan_day, trigger_day]
            # if the advisory was published in between. Check the publication.
            open_day = self._open_day(conn, deployment_id, adv)
            if open_day is not None and last_scan_day < open_day <= trigger_day:
                # It opened (publication) then the scan closed it.
                self._close_open_if_any(conn, deployment_id,
                                        adv["advisory_id"], last_scan_day)
                self._ensure_open(conn, deployment_id, adv, open_day)
                self._close_open_if_any(conn, deployment_id,
                                        adv["advisory_id"], trigger_day)
            else:
                self._close_open_if_any(conn, deployment_id,
                                        adv["advisory_id"], trigger_day)

    def _runs_inside(self, conn, deployment_id, adv, day):
        for eco, package, v in self.packages_as_of(conn, deployment_id, day):
            if eco == adv["ecosystem"] and package == adv["package"]:
                return ranges_contain(v, adv["ranges"])
        return False

    def _open_day(self, conn, deployment_id, adv):
        """Day the exposure opened, or None. An exposure opens on the day
        the deployment started running a version inside a range. That happens
        through a scan (the scan's day) or through advisory publication (the
        advisory's published_day, if the deployment already ran such a
        version)."""
        scan_row = conn.execute(
            "SELECT day, packages FROM scans WHERE deployment_id=? "
            "ORDER BY day DESC LIMIT 1",
            (deployment_id,),
        ).fetchone()
        if scan_row is None:
            return None
        packages = {(e, p): parse_version(e, v)
                    for e, p, v in json.loads(scan_row["packages"])}
        v = packages.get((adv["ecosystem"], adv["package"]))
        if v is None:
            return None
        if not ranges_contain(v, adv["ranges"]):
            return None
        # It currently runs a version inside a range. When did that start?
        # It started on the day the latest scan reported this version, unless
        # the advisory was published later.
        return max(scan_row["day"], adv["published_day"])

    def _ensure_open(self, conn, deployment_id, adv, day):
        """Ensure an exposure is open as of `day` (deployment currently runs
        an inside version). `day` is the day it should be open from."""
        row = self.open_exposure_row(conn, deployment_id, adv["advisory_id"], day)
        if row is not None:
            # The exposure is open. Its `version` must always be the version
            # the deployment runs (spec §9); a rescan that changes the
            # running version while the exposure stays open must refresh it
            # (opened_day and fix_by are untouched — spec §1 rule 5).
            cur = None
            for eco, package, v in self.current_packages(conn, deployment_id)[0]:
                if eco == adv["ecosystem"] and package == adv["package"]:
                    cur = v
                    break
            if cur is not None:
                version = self._stored_version_text(conn, deployment_id,
                                                    adv)
                if row["version"] != version:
                    conn.execute(
                        "UPDATE exposures SET version=? "
                        "WHERE deployment_id=? AND advisory_id=? AND "
                        "opened_day=? AND closed_day IS NULL",
                        (version, deployment_id, adv["advisory_id"],
                         row["opened_day"]),
                    )
            return
        version_key = None
        for eco, package, v in self.current_packages(conn, deployment_id)[0]:
            if eco == adv["ecosystem"] and package == adv["package"]:
                version_key = v
        if version_key is None:
            return
        # It must be open from its open day:
        open_day = max(day, adv["published_day"])
        # But if an earlier exposure was closed after being open, the
        # exposure reopened on `day`. In either case the open day we record
        # is the day rule 2 started to hold from the deployment's current
        # running state.
        fix_by = self.fix_by_for(adv["severity"], open_day)
        version_text = self._stored_version_text(conn, deployment_id, adv)
        conn.execute(
            "INSERT INTO exposures(deployment_id, advisory_id, ecosystem, "
            "package, version, opened_day, closed_day, fix_by) "
            "VALUES(?, ?, ?, ?, ?, ?, NULL, ?)",
            (
                deployment_id,
                adv["advisory_id"],
                adv["ecosystem"],
                adv["package"],
                version_text,
                open_day,
                fix_by,
            ),
        )

    def _stored_version_text(self, conn, deployment_id, adv):
        """The stored version text the deployment runs of the advisory's
        package, as the latest scan wrote it (spec stage-2: a deployment's
        packages and an exposure's version are as the latest scan wrote
        them)."""
        for eco, package, v in self.current_packages(conn, deployment_id)[0]:
            if eco == adv["ecosystem"] and package == adv["package"]:
                # current_packages returns the stored text re-parsed; recover
                # the exact stored text from the scan row.
                row = conn.execute(
                    "SELECT packages FROM scans WHERE deployment_id=? "
                    "ORDER BY day DESC LIMIT 1", (deployment_id,)
                ).fetchone()
                for e, p, vtext in json.loads(row["packages"]):
                    if e == adv["ecosystem"] and p == adv["package"]:
                        return vtext
        return None

    def _stored_version_text_by_key(self, conn, deployment_id, eco, package):
        """The stored version text the deployment runs of (eco, package),
        as the latest scan wrote it, or None."""
        row = conn.execute(
            "SELECT packages FROM scans WHERE deployment_id=? "
            "ORDER BY day DESC LIMIT 1", (deployment_id,)
        ).fetchone()
        if row is None:
            return None
        for e, p, vtext in json.loads(row["packages"]):
            if e == eco and p == package:
                return vtext
        return None

    def via_for(self, conn, deployment_id, eco, package):
        """Top-level packages from which (eco, package) can be reached by
        following requirements between packages the deployment runs.
        Returns a list of package names in package order, no repeats.
        Includes the package itself when it is top-level."""
        pkgs, _last = self.current_packages(conn, deployment_id)
        # Map (eco, package) -> version key
        running = {}
        for e, p, v in pkgs:
            running[(e, p)] = v
        target = (eco, package)
        if target not in running:
            return []
        # Get the stored version text for each package (needed to look up
        # the release's requires).
        row = conn.execute(
            "SELECT packages FROM scans WHERE deployment_id=? "
            "ORDER BY day DESC LIMIT 1", (deployment_id,)
        ).fetchone()
        vtexts = {}
        if row is not None:
            for e, p, vtext in json.loads(row["packages"]):
                vtexts[(e, p)] = vtext
        # Build the requires graph: for each package the deployment runs,
        # find which other packages it requires.
        edges = {}
        for e, p, v in pkgs:
            vtext = vtexts.get((e, p))
            if vtext is None:
                continue
            reqs = self.release_requires(conn, e, p, vtext)
            for r in reqs:
                t = (e, r["package"])
                if t in running:
                    edges.setdefault((e, p), []).append(t)
        # A package is top-level when no other package the deployment runs
        # requires it.
        required_by = set()
        for src, targets in edges.items():
            for t in targets:
                required_by.add(t)
        # Reverse edges: dst -> [src]
        rev = {}
        for src, targets in edges.items():
            for t in targets:
                rev.setdefault(t, []).append(src)
        # BFS from target following reverse edges: find all packages that
        # can reach it.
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
        # Filter to top-level, in package order.
        tops = []
        for e, p, v in pkgs:
            key = (e, p)
            if key in visited and key not in required_by:
                tops.append(p)
        return tops

    def deployment_frozen_on(self, conn, deployment_id, day):
        """True if the deployment is frozen on `day` (any freeze whose
        [from, until] includes day)."""
        row = conn.execute(
            "SELECT 1 FROM freezes WHERE deployment_id=? AND "
            "from_day<=? AND until_day>=? LIMIT 1",
            (deployment_id, day, day),
        ).fetchone()
        return row is not None

    def _close_open_if_any(self, conn, deployment_id, advisory_id, day):
        row = conn.execute(
            "SELECT * FROM exposures WHERE deployment_id=? AND advisory_id=? "
            "AND closed_day IS NULL",
            (deployment_id, advisory_id),
        ).fetchone()
        if row is None:
            return
        # Only close if it is actually open at `day` (it was opened <= day).
        if row["opened_day"] <= day:
            conn.execute(
                "UPDATE exposures SET closed_day=? WHERE deployment_id=? AND "
                "advisory_id=? AND opened_day=?",
                (day, deployment_id, advisory_id, row["opened_day"]),
            )

    # -- plans --------------------------------------------------------------
    def plan_for_day(self, conn, day):
        return conn.execute(
            "SELECT * FROM plans WHERE day=?", (day,)
        ).fetchone()

    # -- idempotency ---------------------------------------------------------
    def idem_get(self, conn, scope, key):
        return conn.execute(
            "SELECT * FROM idem WHERE scope=? AND key=?", (scope, key)
        ).fetchone()

    def idem_put(self, conn, scope, key, path, body, status, resp):
        conn.execute(
            "INSERT INTO idem(scope, key, path, body, status, resp) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (scope, key, path, body, status, resp),
        )

    # -- reset ---------------------------------------------------------------
    def wipe(self, conn):
        for table in (
            "exposures", "plans", "idem", "token_hist", "current_token",
            "scans", "advisories", "releases", "dep_versions", "deployments",
            "yanks", "freezes", "teams", "meta",
        ):
            conn.execute("DELETE FROM " + table)
