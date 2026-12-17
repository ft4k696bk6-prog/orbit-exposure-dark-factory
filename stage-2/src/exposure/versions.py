"""Version text and order per ecosystem (spec stage-2, "Versions").

Each ecosystem has its own way of writing a version and its own order. Two
versions are *the same version* when neither is older than the other, even
when they are written differently. Every rule that compares versions uses
this order.

Each parser returns an opaque comparable *key*. ``compare(a, b)`` returns
-1 / 0 / 1. A text that is not a valid version of the ecosystem, or longer
than 64 characters, raises ``ValidationError`` (422).
"""

import re

from .state import ValidationError

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_NUM = re.compile(r"^(0|[1-9][0-9]{0,8})$")


def _num_ok(s):
    return bool(_NUM.match(s))


def _check_len(text, eco):
    if not isinstance(text, str) or not text or len(text) > MAX_LEN:
        raise ValidationError("invalid %s version" % eco)


# ---------------------------------------------------------------------------
# plain: MAJOR.MINOR.PATCH
# ---------------------------------------------------------------------------

def _parse_plain(text):
    _check_len(text, "plain")
    parts = text.split(".")
    if len(parts) != 3 or not all(_num_ok(p) for p in parts):
        raise ValidationError("invalid plain version")
    return ("plain", tuple(int(p) for p in parts))


# ---------------------------------------------------------------------------
# wren: MAJOR.MINOR.PATCH[-pre][+build]
# ---------------------------------------------------------------------------

def _parse_wren(text):
    _check_len(text, "wren")
    core = text.split("+", 1)[0]  # build metadata ignored for ordering
    if "-" in core:
        base, pre = core.split("-", 1)
    else:
        base, pre = core, None
    parts = base.split(".")
    if len(parts) != 3 or not all(_num_ok(p) for p in parts):
        raise ValidationError("invalid wren version")
    if pre is None:
        return ("wren", tuple(int(p) for p in parts), 1, None)
    ids = pre.split(".")
    for i in ids:
        if not i or not all(c.isalnum() or c == "-" for c in i):
            raise ValidationError("invalid wren version")
    norm = []
    for i in ids:
        if i.isdigit():
            if len(i) > 9 or (len(i) > 1 and i[0] == "0"):
                raise ValidationError("invalid wren version")
            norm.append((0, int(i)))
        else:
            norm.append((1, i))
    return ("wren", tuple(int(p) for p in parts), 0, tuple(norm))


def _wren_pre_cmp(a, b):
    for x, y in zip(a, b):
        if x == y:
            continue
        if x[0] != y[0]:
            # a numeric identifier is newer than an alphanumeric one
            return -1 if x[0] == 1 else 1
        if x[0] == 0:
            return -1 if x[1] < y[1] else 1
        return -1 if x[1] < y[1] else 1
    if len(a) != len(b):
        return -1 if len(a) < len(b) else 1  # prefix is older
    return 0


# ---------------------------------------------------------------------------
# heron: [epoch!]release[a#|b#|rc#|.post#|.dev#]
#   release: 1 to 5 dot-separated numbers; a suffix is a bare a#/b#/rc#
#   attached to the last number, or a dotted .post#/.dev# component.
# ---------------------------------------------------------------------------

_HERON_BARE = re.compile(r"^(a|b|rc)(0|[1-9][0-9]{0,8})$")
_HERON_DOTTED = re.compile(r"^(post|dev)(0|[1-9][0-9]{0,8})$")


def _parse_heron(text):
    _check_len(text, "heron")
    epoch = 0
    rest = text
    if "!" in rest:
        e, _, r = rest.partition("!")
        if not _num_ok(e):
            raise ValidationError("invalid heron version")
        epoch = int(e)
        rest = r
    parts = rest.split(".")
    if not (1 <= len(parts) <= 6):
        raise ValidationError("invalid heron version")
    suffix_kind = 4  # 0 dev, 1 a, 2 b, 3 rc, 4 none, 5 post
    suffix_num = None
    # A bare suffix (a#/b#/rc#) attaches to the last number; a dotted
    # suffix (.post#/.dev#) is a final dot-separated component.
    last = parts[-1]
    if not last.isdigit():
        m = _HERON_DOTTED.match(last)
        if m:  # .post# / .dev#
            suffix_kind = 5 if m.group(1) == "post" else 0
            suffix_num = int(m.group(2))
            parts = parts[:-1]
        else:
            # a# / b# / rc# attached to the last release number: the
            # component is <release-number><a|b|rc><suffix-number>
            m = re.fullmatch(r"(.+?)(rc|a|b)(0|[1-9][0-9]{0,8})", last)
            if not m:
                raise ValidationError("invalid heron version")
            head = m.group(1)
            if not head or not head.isdigit() or len(head) > 9 or (len(head) > 1 and head[0] == "0"):
                raise ValidationError("invalid heron version")
            parts = parts[:-1] + [head]
            suffix_kind = {"a": 1, "b": 2, "rc": 3}[m.group(2)]
            suffix_num = int(m.group(3))
    rel = []
    for comp in parts:
        if not _num_ok(comp):
            raise ValidationError("invalid heron version")
        rel.append(int(comp))
    if not (1 <= len(rel) <= 5):
        raise ValidationError("invalid heron version")
    return ("heron", epoch, tuple(rel), suffix_kind, suffix_num)


# ---------------------------------------------------------------------------
# crane: [epoch:]upstream[-revision]
# ---------------------------------------------------------------------------

_CRANE_ALLOWED = set(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+~"
)
_CRANE_NUM = re.compile(r"^[0-9]{1,9}$")


def _crane_run_ok(s):
    for c in s:
        if c not in _CRANE_ALLOWED:
            return False
    run = 0
    for c in s:
        if c.isdigit():
            run += 1
            if run > 9:
                return False
        else:
            run = 0
    return True


def _parse_crane(text):
    _check_len(text, "crane")
    epoch = 0
    rest = text
    if ":" in rest:
        e, _, r = rest.partition(":")
        if not _num_ok(e):
            raise ValidationError("invalid crane version")
        epoch = int(e)
        rest = r
    if "-" in rest:
        upstream, _, rev = rest.partition("-")
        if not _CRANE_NUM.match(rev):
            raise ValidationError("invalid crane version")
        revision = int(rev)
    else:
        upstream, revision = rest, 0
    if not upstream or upstream[0] not in "0123456789":
        raise ValidationError("invalid crane version")
    if not _crane_run_ok(upstream):
        raise ValidationError("invalid crane version")
    return ("crane", epoch, upstream, revision)


def _crane_split(s):
    runs, i, n = [], 0, len(s)
    while i <= n:
        j = i
        while j < n and not s[j].isdigit():
            j += 1
        runs.append((0, s[i:j]))
        if j >= n:
            break
        i = j
        k = i
        while k < n and s[k].isdigit():
            k += 1
        runs.append((1, s[i:k]))
        if k >= n:
            break
        i = k
    return runs


def _crane_rank(c):
    # ~ < end-of-run (handled separately) < letters (string compare) < '.' < '+'
    if c == "~":
        return 0
    if c == ".":
        return 2
    if c == "+":
        return 3
    return 1  # letters


def _crane_cmp_runs(a, b):
    ra, rb = _crane_split(a), _crane_split(b)
    for (ka, sa), (kb, sb) in zip(ra, rb):
        if ka != kb:
            return -1 if len(ra) < len(rb) else 1
        if ka == 1:  # digit runs as numbers, empty = 0
            na, nb = int(sa) if sa else 0, int(sb) if sb else 0
            if na != nb:
                return -1 if na < nb else 1
        else:  # non-digit runs char by char
            for ca, cb in zip(sa, sb):
                rka, rkb = _crane_rank(ca), _crane_rank(cb)
                if rka != rkb:
                    return -1 if rka < rkb else 1
                if ca.isalpha() and cb.isalpha() and ca != cb:
                    return -1 if ca < cb else 1
            if len(sa) != len(sb):  # end-of-run is older than any letter
                return -1 if len(sa) < len(sb) else 1
    if len(ra) != len(rb):
        return -1 if len(ra) < len(rb) else 1
    return 0


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def _parse(eco, text):
    if eco not in ECOSYSTEMS:
        raise ValidationError("unknown ecosystem")
    if eco == "plain":
        return _parse_plain(text)
    if eco == "wren":
        return _parse_wren(text)
    if eco == "heron":
        return _parse_heron(text)
    return _parse_crane(text)


def parse_version(eco, text):
    return _parse(eco, text)


def compare(a, b):
    if a == b:
        return 0
    if a[0] != b[0]:
        raise ValidationError("cross-ecosystem compare")
    kind = a[0]
    if kind == "plain":
        return -1 if a[1] < b[1] else 1
    if kind == "wren":
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
        if a[2] != b[2]:  # 1 = no pre-release (newer), 0 = pre
            return 1 if a[2] > b[2] else -1
        return _wren_pre_cmp(a[3], b[3])
    if kind == "heron":
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
        ra, rb = a[2], b[2]
        for i in range(max(len(ra), len(rb))):
            ca = ra[i] if i < len(ra) else 0
            cb = rb[i] if i < len(rb) else 0
            if ca != cb:
                return -1 if ca < cb else 1
        if a[3] != b[3]:
            return -1 if a[3] < b[3] else 1
        if a[3] == 4:
            return 0
        return -1 if a[4] < b[4] else (1 if a[4] != b[4] else 0)
    if kind == "crane":
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
        c = _crane_cmp_runs(a[2], b[2])
        if c != 0:
            return c
        if a[3] != b[3]:
            return -1 if a[3] < b[3] else 1
        return 0
    raise ValidationError("unknown version kind")


def is_newer(a, b):
    return compare(a, b) == 1


def same(a, b):
    return compare(a, b) == 0
