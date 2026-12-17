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

    def advisory_at(self, conn, advisory_id, day, known_day=None):
        """Advisory as it was at the end of `day`: the ranges/severity of
        its last amendment at or before `day` (or its published values),
        covering nothing before publication or after withdrawal. With
        ``known_day`` (a `known` read) only amendments accepted at or
        before that day count as known. Returns (advisory_dict,
        in_coverage) where in_coverage is False when the advisory does
        not cover on that day.

        The moment value is built from the immutable published values
        (``published_ranges``/``published_severity``) plus the amendments
        up to `day` — never from the current ``ranges``/``severity``
        columns, which a later amendment overwrites (D-S4-1)."""
        a = self.advisory(conn, advisory_id)
        if a is None:
            return None, False
        # Withdrawal: covers nothing after withdrawal.
        if a["withdrawn_day"] is not None and a["withdrawn_day"] <= day:
            return a, False
        # Before publication: covers nothing. For a known read, the
        # publication must be at or before known_day (the service knew it
        # at end of known_day) — not at or before day (which may be
        # earlier than known_day).
        pub_check_day = known_day if known_day is not None else day
        if a["published_day"] > pub_check_day:
            return a, False
        # Start from the immutable published values.
        a = dict(a)
        pub_ranges = a.get("published_ranges")
        pub_severity = a.get("published_severity")
        if pub_ranges is not None:
            a["ranges_text"] = json.loads(pub_ranges)
            a["ranges"] = []
            eco = a["ecosystem"]
            for r in a["ranges_text"]:
                a["ranges"].append(
                    {
                        "introduced": parse_version(eco, r["introduced"])
                        if r["introduced"] is not None else None,
                        "fixed": parse_version(eco, r["fixed"])
                        if r["fixed"] is not None else None,
                    }
                )
        if pub_severity is not None:
            a["severity"] = pub_severity
        # Amendment: last amendment at or before day. With ``known_day``
        # (a `known` read) only amendments accepted at or before that day
        # are part of what was known.
        if known_day is not None:
            am = conn.execute(
                "SELECT ranges, severity FROM advisory_amendments "
                "WHERE advisory_id=? AND day<=? AND day<=? "
                "ORDER BY day DESC LIMIT 1",
                (advisory_id, day, known_day),
            ).fetchone()
        else:
            am = conn.execute(
                "SELECT ranges, severity FROM advisory_amendments "
                "WHERE advisory_id=? AND day<=? ORDER BY day DESC LIMIT 1",
                (advisory_id, day),
            ).fetchone()
        if am is not None:
            if am["ranges"] is not None:
                a["ranges_text"] = json.loads(am["ranges"])
                a["ranges"] = []
                eco = a["ecosystem"]
                for r in a["ranges_text"]:
                    a["ranges"].append(
                        {
                            "introduced": parse_version(eco, r["introduced"])
                            if r["introduced"] is not None else None,
                            "fixed": parse_version(eco, r["fixed"])
                            if r["fixed"] is not None else None,
                        }
                    )
            if am["severity"] is not None:
                a["severity"] = am["severity"]
            else:
                # Ranges-only amendment: the severity is the one from the
                # last amendment that set it (or the published value).
                sev_q = (
                    "SELECT severity FROM advisory_amendments "
                    "WHERE advisory_id=? AND day<=? AND severity IS NOT NULL "
                    "ORDER BY day DESC LIMIT 1"
                )
                sev_args = (advisory_id, day)
                if known_day is not None:
                    sev_q = (
                        "SELECT severity FROM advisory_amendments "
                        "WHERE advisory_id=? AND day<=? AND day<=? "
                        "AND severity IS NOT NULL "
                        "ORDER BY day DESC LIMIT 1"
                    )
                    sev_args = (advisory_id, day, known_day)
                sev_row = conn.execute(sev_q, sev_args).fetchone()
                if sev_row is not None:
                    a["severity"] = sev_row["severity"]
                # else: keep the published severity (already set above)
        return a, True

    def last_scan_day(self, conn, deployment_id):
        """Highest day among the deployment's scans, or None."""
        row = conn.execute(
            "SELECT MAX(day) AS d FROM scans WHERE deployment_id=?",
            (deployment_id,),
        ).fetchone()
        return row["d"] if row and row["d"] is not None else None

    def acceptance_for(self, conn, deployment_id, advisory_id, day):
        """Highest until among acceptances of (deployment, advisory)
        covering `day` (from <= day <= until), or None."""
        row = conn.execute(
            "SELECT MAX(until_day) AS u FROM acceptances "
            "WHERE deployment_id=? AND advisory_id=? "
            "AND from_day<=? AND until_day>=?",
            (deployment_id, advisory_id, day, day),
        ).fetchone()
        return row["u"] if row else None

    def all_advisories(self, conn):
        return [self.advisory(conn, r["advisory_id"]) for r in conn.execute("SELECT * FROM advisories").fetchall()]

    def advisories_at(self, conn, day):
        """Advisories as known at the end of `day`: every advisory published
        up to `day`, with the ranges/severity of its last amendment up to
        `day` (or its published values) and covering nothing after a
        withdrawal up to `day`. Used by moment reads (as_of/known).
        Built from the immutable published values plus amendments up to
        `day` — never from the current ``ranges``/``severity`` columns
        (D-S4-1)."""
        rows = conn.execute(
            "SELECT * FROM advisories WHERE published_day<=?", (day,)
        ).fetchall()
        out = []
        for r in rows:
            a = dict(r)
            eco = a["ecosystem"]
            # Start from the immutable published values.
            pub_ranges = a.get("published_ranges")
            raw = pub_ranges if pub_ranges is not None else a["ranges"]
            a["ranges_text"] = json.loads(raw)
            a["ranges"] = json.loads(raw)
            if a.get("published_severity") is not None:
                a["severity"] = a["published_severity"]
            if a["withdrawn_day"] is not None and a["withdrawn_day"] <= day:
                a["covers"] = False
                out.append(a)
                continue
            am = conn.execute(
                "SELECT ranges, severity FROM advisory_amendments "
                "WHERE advisory_id=? AND day<=? ORDER BY day DESC LIMIT 1",
                (a["advisory_id"], day),
            ).fetchone()
            if am is not None:
                if am["ranges"] is not None:
                    a["ranges_text"] = json.loads(am["ranges"])
                    a["ranges"] = json.loads(am["ranges"])
                if am["severity"] is not None:
                    a["severity"] = am["severity"]
            a["covers"] = True
            out.append(a)
        return out

    def advisories_at_parsed(self, conn, day):
        """As advisories_at, with `ranges` parsed to comparable keys."""
        out = []
        for a in self.advisories_at(conn, day):
            a = dict(a)
            eco = a["ecosystem"]
            parsed = []
            for r in a["ranges_text"]:
                parsed.append({
                    "introduced": parse_version(eco, r["introduced"])
                    if r["introduced"] is not None else None,
                    "fixed": parse_version(eco, r["fixed"])
                    if r["fixed"] is not None else None,
                })
            a["ranges"] = parsed
            out.append(a)
        return out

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

    def _in_range_at(self, conn, deployment_id, adv, day):
        """Whether the deployment runs the advisory's package inside the
        advisory's ranges (as of `day`), using the advisory's values at
        that moment (amended/withdrawal-aware)."""
        pkgs = self.packages_as_of(conn, deployment_id, day)
        for eco, package, v in pkgs:
            if eco == adv["ecosystem"] and package == adv["package"]:
                return ranges_contain(v, adv["ranges"])
        return False

    def _first_moment_in(self, conn, deployment_id, adv):
        """Day rule 2 first started to hold for this deployment+advisory
        given the advisory's current (amendment-aware) values, or None."""
        # Walk all events (scans, publication, amendments) in order and
        # find the first day on which the deployment runs an in-range
        # version while the advisory covers it.
        # Gather candidate days: publication day, amendment days, scan days.
        days = set()
        days.add(adv["published_day"])
        rows = conn.execute(
            "SELECT day FROM advisory_amendments WHERE advisory_id=?",
            (adv["advisory_id"],),
        ).fetchall()
        for r in rows:
            days.add(r["day"])
        if adv["withdrawn_day"] is not None:
            days.add(adv["withdrawn_day"])
        rows = conn.execute(
            "SELECT day FROM scans WHERE deployment_id=?",
            (deployment_id,),
        ).fetchall()
        for r in rows:
            days.add(r["day"])
        days.add(0)
        for d in sorted(days):
            adv_at, covers = self.advisory_at(conn, adv["advisory_id"], d)
            if not covers:
                continue
            if self._in_range_at(conn, deployment_id, adv_at, d):
                return d
        return None

    def recompute_exposures(self, conn, deployment_id):
        """Moment-based recompute (stage-4): for each advisory that has an
        exposure row or whose package the deployment runs, determine the
        open intervals under the advisory's amendment-aware values and
        rewrite the deployment's exposure rows."""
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
            if (a["ecosystem"], a["package"]) in pkg_set
            or a["advisory_id"] in exposed
            or a["withdrawn_day"] is not None
        ]
        # Remove all existing rows for this deployment; we rewrite them.
        conn.execute(
            "DELETE FROM exposures WHERE deployment_id=?",
            (deployment_id,),
        )
        for adv in relevant:
            self._recompute_intervals(conn, deployment_id, adv)

    def _intervals_for(self, conn, deployment_id, adv, known_day=None):
        """Open intervals (open_day, close_day or None) for (deployment,
        advisory) where moment-based rule 2 holds, evaluated over the
        event set the service knew at the end of ``known_day`` (default:
        now — the full event set).

        ``adv`` is the advisory as of the day read (its ranges/severity
        reflect the last amendment up to that day); the amendment table is
        still read in full so a late amendment reshapes only the days
        after it, never the past (D-S4-1). Candidate event days are
        publication, amendments, withdrawal and the deployment's scans,
        each kept only when dated at most the day read and, with
        ``known_day``, accepted at or before it."""
        days = set()
        days.add(adv["published_day"])
        for r in conn.execute(
            "SELECT day FROM advisory_amendments WHERE advisory_id=?",
            (adv["advisory_id"],),
        ).fetchall():
            if known_day is not None and r["day"] > known_day:
                continue
            days.add(r["day"])
        if adv["withdrawn_day"] is not None:
            if known_day is None or adv["withdrawn_day"] <= known_day:
                days.add(adv["withdrawn_day"])
        for r in conn.execute(
            "SELECT day FROM scans WHERE deployment_id=?",
            (deployment_id,),
        ).fetchall():
            d = r["day"]
            if known_day is not None and d > known_day:
                continue
            days.add(d)
        sorted_days = sorted(days)
        # Evaluate rule 2 at each event day; the state holds from that day
        # until just before the next event day.
        states = []  # (day, in_range)
        for d in sorted_days:
            adv_at, covers = self.advisory_at(conn, adv["advisory_id"], d,
                                              known_day=known_day)
            inr = covers and self._in_range_at(conn, deployment_id, adv_at, d)
            states.append((d, inr))
        # Build intervals: a state starting at day d_i holds for
        # [d_i, d_{i+1}). Find maximal in-range runs.
        intervals = []  # (open_day, close_day or None)
        i = 0
        n = len(states)
        while i < n:
            d_i, inr_i = states[i]
            if not inr_i:
                i += 1
                continue
            # Start of an in-range run at d_i.
            close = None
            j = i + 1
            while j < n and states[j][1]:
                j += 1
            if j < n:
                close = states[j][0]  # closes at the next event day
            intervals.append((d_i, close))
            i = j
        return intervals

    def _recompute_intervals(self, conn, deployment_id, adv):
        """Rewrite exposure rows for (deployment, advisory) from the
        moment-based intervals where rule 2 holds (full current event
        set; the write path always stores the whole history)."""
        intervals = self._intervals_for(conn, deployment_id, adv)
        # Persist the intervals.
        eco, pkg = adv["ecosystem"], adv["package"]
        for open_day, close_day in intervals:
            # Version: what the deployment ran on open_day.
            pkgs_at = self.packages_as_of(conn, deployment_id, open_day)
            version_text = None
            for e, p, v in pkgs_at:
                if e == eco and p == pkg:
                    srow = conn.execute(
                        "SELECT packages FROM scans WHERE deployment_id=? "
                        "AND day<=? ORDER BY day DESC LIMIT 1",
                        (deployment_id, open_day),
                    ).fetchone()
                    if srow is not None:
                        for e2, p2, vtext in json.loads(srow["packages"]):
                            if e2 == eco and p2 == pkg:
                                version_text = vtext
                    break
            if version_text is None:
                version_text = "0.0.0"
            # fix_by from the severity on the day read — but the row stores
            # the value at open time; reads recompute it per day (stage-4).
            # Store the severity-based value at open day for reference.
            fix_by = self.fix_by_for(adv["severity"], open_day)
            conn.execute(
                "INSERT INTO exposures(deployment_id, advisory_id, "
                "ecosystem, package, version, opened_day, closed_day, "
                "fix_by) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (deployment_id, adv["advisory_id"], eco, pkg,
                 version_text, open_day, close_day, fix_by),
            )

    def exposures_open_on(self, conn, day):
        """All exposures open on `day`: list of dicts (with parsed fields).
        `exploited`, `overdue`, `accepted_until` and `fix_by` are computed
        relative to `day` using the advisory's values at that moment
        (stage-4: fix_by = opened_day + days for the severity on the day
        read; accepted exposures are not overdue and weigh 0)."""
        out = []
        rows = conn.execute(
            "SELECT * FROM exposures WHERE opened_day <= ? "
            "AND (closed_day IS NULL OR closed_day > ?) "
            "ORDER BY deployment_id, advisory_id",
            (day, day),
        ).fetchall()
        for row in rows:
            row = dict(row)
            adv_at, covers = self.advisory_at(conn, row["advisory_id"], day)
            if adv_at is None or not covers:
                # Covers nothing on this day: not open here.
                continue
            row["advisory"] = adv_at
            row["exploited"] = (adv_at["exploited_day"] is not None
                                and adv_at["exploited_day"] <= day)
            # fix_by per stage-4 rule 5: opened_day + days for the
            # advisory's severity ON THE DAY READ.
            row["fix_by"] = self.fix_by_for(adv_at["severity"],
                                            row["opened_day"])
            # D-S4-5: the version is the one the deployment ran at end of
            # `day` (the row's stored version is the opened-day version).
            srow = conn.execute(
                "SELECT packages FROM scans WHERE deployment_id=? "
                "AND day<=? ORDER BY day DESC LIMIT 1",
                (row["deployment_id"], day),
            ).fetchone()
            if srow is not None:
                for e2, p2, vtext in json.loads(srow["packages"]):
                    if e2 == row["ecosystem"] and p2 == row["package"]:
                        row["version"] = vtext
                        break
            accepted_until = self.acceptance_for(
                conn, row["deployment_id"], row["advisory_id"], day)
            row["accepted_until"] = accepted_until
            if accepted_until is not None:
                row["overdue"] = False
            else:
                row["overdue"] = day > row["fix_by"]
            out.append(row)
        out.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return out

    def exposures_at_moment(self, conn, day, known_day=None):
        """Exposures open at the end of `day` as the service knew them at
        the end of `known_day` (default: now — the full event set).

        The event set is filtered to requests dated at most the moment:
        publications, amendments and withdrawals up to `day`, the
        deployment's scans up to `day`; when `known_day` is given,
        additionally to requests accepted at or before `known_day`
        (same-day replacements: the last accepted wins, which the
        persisted tables already hold). This is what keeps a late
        amendment or withdrawal from rewriting a past read (D-S4-1).
        `fix_by` uses the advisory's severity as of `day`;
        `accepted_until`/`overdue` are relative to `day`."""
        # Advisories visible: published by the day read, OR for a known
        # read, published by known_day (the service knew it at end of
        # known_day). Part 5: the known read must not erase the past of
        # as_of..known — a late publication must not move opened_day.
        adv_day = known_day if known_day is not None else day
        out = []
        for d in self.all_deployments(conn):
            dep_id = d["deployment_id"]
            for a in self.advisories_at_parsed(conn, adv_day):
                if known_day is not None and a["published_day"] > known_day:
                    # Not yet known at the end of `known_day`: nothing is
                    # open as known there.
                    continue
                # Intervals over the event set known at `known_day`
                # (or now): a late amendment/withdrawal never reshapes
                # the past (D-S4-1).
                intervals = self._intervals_for(conn, dep_id, a,
                                                known_day=known_day)
                for open_day, close_day in intervals:
                    # D-S4-3: the exposure's opened_day is the day the
                    # deployment first ran an in-range version (the
                    # interval's open day), NOT the advisory's
                    # publication day. A late publication must not move
                    # opened_day — the known read must not erase the
                    # past of as_of..known.
                    if open_day > day or (close_day is not None
                                          and close_day <= day):
                        continue
                    # The exposure must also be covered on the day read
                    # (withdrawn after it, or not yet published, close it).
                    adv_at, covers = self.advisory_at(
                        conn, a["advisory_id"], day, known_day=known_day)
                    if adv_at is None or not covers:
                        continue
                    # D-S4-3: the running version at the moment is the
                    # latest scan at or before the read day (as_of), not
                    # at or before the open day. `known` governs which
                    # requests were accepted, not which scan is running.
                    version_text = "0.0.0"
                    srow = conn.execute(
                        "SELECT packages FROM scans WHERE deployment_id=? "
                        "AND day<=? ORDER BY day DESC LIMIT 1",
                        (dep_id, day),
                    ).fetchone()
                    if srow is not None:
                        for e2, p2, vtext in json.loads(srow["packages"]):
                            if e2 == a["ecosystem"] and p2 == a["package"]:
                                version_text = vtext
                    fix_by = self.fix_by_for(adv_at["severity"], open_day)
                    accepted_until = self.acceptance_for(
                        conn, dep_id, a["advisory_id"], day)
                    row = {
                        "deployment_id": dep_id,
                        "advisory_id": a["advisory_id"],
                        "ecosystem": a["ecosystem"],
                        "package": a["package"],
                        "version": version_text,
                        "opened_day": open_day,
                        "closed_day": close_day,
                        "fix_by": fix_by,
                        "advisory": adv_at,
                        "exploited": (adv_at["exploited_day"] is not None
                                      and adv_at["exploited_day"] <= day),
                        "accepted_until": accepted_until,
                        "overdue": (accepted_until is None
                                    and day > fix_by),
                    }
                    out.append(row)
        out.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return out

    def weight_of(self, conn, row, day):
        crit, _windows = self.criticality_at(conn, row["deployment_id"], day)
        if crit is None:
            return 0
        if row.get("accepted_until") is not None:
            # An accepted exposure weighs 0 on a day it is accepted.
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
        adv, covers = self.advisory_at(conn, advisory_id,
                                       day if day is not None
                                       else self.highest_day(conn))
        row["advisory"] = adv
        row["exploited"] = adv["exploited_day"] is not None
        row["overdue"] = (day if day is not None
                          else self.highest_day(conn)) > row["fix_by"]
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
            "scans", "advisory_amendments", "advisories", "acceptances",
            "releases", "dep_versions", "deployments",
            "yanks", "freezes", "teams", "meta",
        ):
            conn.execute("DELETE FROM " + table)
