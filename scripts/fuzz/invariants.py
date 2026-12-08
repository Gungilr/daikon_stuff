"""Daikon invariants as executable checks, for the fuzz loop.

Parses Daikon's text report (score_invariants.parse_report) and compiles the
invariant forms that matter for scalar program points into predicates over one
sample (a {variable: int} row from score_invariants.parse_dtrace, with orig()
already resolved):

    x == c   x != c   x < c   x <= c   x > c   x >= c      (and c on the left)
    x one of { c1, c2, ... }
    x == y   x != y   x < y   x <= y   x > y   x >= y
    a*x + b*y + ... + c == 0                                 (linear equalities)
    (A) ==> (B)   (A) <==> (B)       with A and B any form above (conditional
                                     invariants, which Daikon reports when given
                                     splitting conditions)

Sequence forms over arrays (rows carry them as tuples):
    E op E            E: a scalar, c, size(a[]), size(a[])-1, a[i], a[i].offN,
                      orig(...) of any of these; also a[] == orig(a[])
    a[] elements op E     a[] elements != null     a[] elements has only one value
    x in a[]          a[] sorted by op

Anything else (modulus, cross-sample "x has only one value", post(), ...) is
left uncompiled and counted; the loop never guesses at a form it cannot
evaluate. A predicate returns None when a variable it needs is missing from
the row, or an index is out of range.
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import score_invariants as S  # noqa: E402

VAR = r"(?:orig\()?(?:::)?[A-Za-z_][\w]*\)?"
NUM = r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?L?"
OPS = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b,
       "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b}
FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}


def _num(s):
    s = s.rstrip("L")
    return float(s) if any(c in s for c in ".eE") else int(s)


class Inv:
    """One compiled invariant: `kind`, the variables, constants, and `holds(row)`."""
    __slots__ = ("ppt", "text", "kind", "vars", "consts", "op", "fn")

    def __init__(self, ppt, text, kind, vars_, consts, op, fn):
        self.ppt, self.text, self.kind = ppt, text, kind
        self.vars, self.consts, self.op, self.fn = vars_, consts, op, fn

    @property
    def key(self):
        return (self.ppt, self.text)

    def holds(self, row):
        if any(v not in row for v in self.vars):
            return None
        try:
            return bool(self.fn(row))
        except (TypeError, ZeroDivisionError, Unknown):
            return None

    def __repr__(self):
        return f"Inv({self.ppt} | {self.text})"


def compile_inv(ppt, text):
    t = text.strip()
    m = re.fullmatch(r"\((.+)\)\s+(==>|<==>)\s+\((.+)\)", t)
    if m:
        # Conditional invariants (from a splitter): both sides must compile.
        a, b = compile_inv(ppt, m.group(1)), compile_inv(ppt, m.group(3))
        if a is None or b is None:
            return None
        both = a.vars + tuple(v for v in b.vars if v not in a.vars)
        if m.group(2) == "==>":
            fn = lambda r: (not a.fn(r)) or b.fn(r)
        else:
            fn = lambda r: a.fn(r) == b.fn(r)
        return Inv(ppt, t, "implies", both, (), m.group(2), fn)
    m = re.fullmatch(rf"({VAR}) one of \{{ ({NUM}(?:, {NUM})*) \}}", t)
    if m:
        v = m.group(1)
        vals = {_num(x) for x in m.group(2).split(", ")}
        return Inv(ppt, t, "oneof", (v,), tuple(sorted(vals)), None, lambda r: r[v] in vals)
    m = re.fullmatch(rf"({VAR}) (==|!=|<=|>=|<|>) ({NUM})", t)
    if m:
        v, op, c = m.group(1), m.group(2), _num(m.group(3))
        f = OPS[op]
        return Inv(ppt, t, "const", (v,), (c,), op, lambda r: f(r[v], c))
    m = re.fullmatch(rf"({NUM}) (==|!=|<=|>=|<|>) ({VAR})", t)
    if m:
        c, op, v = _num(m.group(1)), FLIP[m.group(2)], m.group(3)
        f = OPS[op]
        return Inv(ppt, t, "const", (v,), (c,), op, lambda r: f(r[v], c))
    m = re.fullmatch(rf"({VAR}) (==|!=|<=|>=|<|>) ({VAR})", t)
    if m:
        a, op, b = m.group(1), m.group(2), m.group(3)
        f = OPS[op]
        return Inv(ppt, t, "rel", (a, b), (), op, lambda r: f(r[a], r[b]))
    lin = _linear(t)
    if lin is not None:
        coeffs, const = lin
        vs = tuple(coeffs)
        return Inv(ppt, t, "linear", vs, (const,), "==",
                   lambda r: abs(sum(c * r[v] for v, c in coeffs.items()) + const) < 1e-6)
    if "[" in t or "size(" in t:
        return _compile_seq(ppt, t)
    return None


# ------------------------------------------------------------ sequence forms
class Unknown(Exception):
    """A value the row cannot give (missing variable, index out of range, null)."""


_TOK = re.compile(r"\s*(size\(|orig\(|post\(|\.off\d+|\[\]|\[|\]|\(|\)|-?\d+|"
                  r"(?:::)?[A-Za-z_]\w*|[-+*])")


def _tokens(s):
    out, pos = [], 0
    s = s.strip()
    while pos < len(s):
        m = _TOK.match(s, pos)
        if not m or m.end() == pos:
            return None
        out.append(m.group(1))
        pos = m.end()
    return out


class _P:
    """Recursive descent over one Daikon expression. Nodes are (is_seq, fn)
    with fn(row, orig) -> value; orig() switches lookups to the entry state."""

    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, want=None):
        tok = self.peek()
        if tok is None or (want is not None and tok != want):
            raise ValueError(tok)
        self.i += 1
        return tok

    @staticmethod
    def _get(row, key, orig):
        k = f"orig({key})" if orig else key
        if k not in row:
            raise Unknown(k)
        return row[k]

    def expr(self):
        is_seq, f = self.atom()
        while self.peek() in ("+", "-") and not is_seq:
            op = self.take()
            n = int(self.take())
            g, f = f, (lambda g, d: lambda r, o: g(r, o) + d)(f, n if op == "+" else -n)
        if self.peek() is not None and self.peek().startswith("-") and self.peek()[1:].isdigit() \
                and not is_seq:
            n = int(self.take())                       # "size(a[])-1" tokenises as "-1"
            f = (lambda g, d: lambda r, o: g(r, o) + d)(f, n)
        return is_seq, f

    def atom(self):
        tok = self.take()
        if re.fullmatch(r"-?\d+", tok):
            n = int(tok)
            return False, lambda r, o: n
        if tok == "size(":
            is_seq, f = self.expr()
            self.take(")")
            if not is_seq:
                raise ValueError("size of scalar")

            def size(r, o, f=f):
                v = f(r, o)
                if v is None:
                    raise Unknown("null")
                return len(v)
            return False, size
        if tok == "orig(":
            is_seq, f = self.expr()
            self.take(")")
            return is_seq, lambda r, o, f=f: f(r, True)
        if tok == "post(" or not re.fullmatch(r"(?:::)?[A-Za-z_]\w*", tok):
            raise ValueError(tok)
        name = tok
        nxt = self.peek()
        if nxt == "[]":
            self.take()
            off = self.take() if (self.peek() or "").startswith(".off") else ""
            key = f"{name}[..]{off}"
            return True, lambda r, o, key=key: self._get(r, key, o)
        if nxt == "[":
            self.take()
            idx_seq, idx = self.expr()
            self.take("]")
            if idx_seq:
                raise ValueError("sequence index")
            off = self.take() if (self.peek() or "").startswith(".off") else ""
            key = f"{name}[..]{off}"

            def elem(r, o, key=key, idx=idx):
                seq = self._get(r, key, o)
                i = idx(r, o)
                if seq is None or not isinstance(i, int) or not 0 <= i < len(seq) \
                        or seq[i] is None:
                    raise Unknown("index")
                return seq[i]
            return False, elem
        return False, lambda r, o, name=name: self._get(r, name, o)


def _side(text):
    toks = _tokens(text)
    if not toks:
        return None
    p = _P(toks)
    try:
        node = p.expr()
    except (ValueError, IndexError):
        return None
    return node if p.i == len(toks) else None


def _seq_vals(v):
    if v is None or any(e is None for e in v):
        raise Unknown("null")
    return v


def _compile_seq(ppt, t):
    m = re.fullmatch(r"(.+?) elements != null", t)
    if m:
        a = _side(m.group(1))
        if a and a[0]:
            return Inv(ppt, t, "seq", (), (), "!=",
                       lambda r, f=a[1]: all(e != 0 for e in _seq_vals(f(r, False))))
        return None
    m = re.fullmatch(r"(.+?) elements has only one value", t)
    if m:
        a = _side(m.group(1))
        if a and a[0]:
            return Inv(ppt, t, "seq", (), (), "==",
                       lambda r, f=a[1]: len(set(_seq_vals(f(r, False)))) <= 1)
        return None
    m = re.fullmatch(r"(.+?) sorted by (<=|<|>=|>|==)", t)
    if m:
        a, op = _side(m.group(1)), OPS[m.group(2)]
        if a and a[0]:
            return Inv(ppt, t, "seq", (), (), m.group(2),
                       lambda r, f=a[1]: all(op(x, y) for x, y in zip(_seq_vals(f(r, False)),
                                                                     _seq_vals(f(r, False))[1:])))
        return None
    m = re.fullmatch(r"(.+?) elements (==|!=|<=|>=|<|>) (.+)", t)
    if m:
        a, op, b = _side(m.group(1)), OPS[m.group(2)], _side(m.group(3))
        if a and b and a[0] and not b[0]:
            return Inv(ppt, t, "seq", (), (), m.group(2),
                       lambda r, f=a[1], g=b[1]: (lambda v: all(op(e, v) for e in
                                                                _seq_vals(f(r, False))))(g(r, False)))
        return None
    m = re.fullmatch(r"(.+?) in (.+)", t)
    if m:
        a, b = _side(m.group(1)), _side(m.group(2))
        if a and b and not a[0] and b[0]:
            return Inv(ppt, t, "seq", (), (), "in",
                       lambda r, f=a[1], g=b[1]: f(r, False) in _seq_vals(g(r, False)))
        return None
    m = re.fullmatch(r"(.+?) (==|!=|<=|>=|<|>) (.+)", t)
    if m:
        a, op, b = _side(m.group(1)), OPS[m.group(2)], _side(m.group(3))
        if not a or not b or a[0] != b[0] or (a[0] and m.group(2) not in ("==", "!=")):
            return None
        if a[0]:
            return Inv(ppt, t, "seq", (), (), m.group(2),
                       lambda r, f=a[1], g=b[1]: op(_seq_vals(f(r, False)), _seq_vals(g(r, False))))
        return Inv(ppt, t, "seq", (), (), m.group(2),
                   lambda r, f=a[1], g=b[1]: op(f(r, False), g(r, False)))
    return None


def _linear(t):
    s = S.fold_signs(t.replace(" ", ""))
    if not s.endswith("==0") or "[" in s:
        return None
    body = s[:-3]
    coeffs, const, pos = {}, 0.0, 0
    for m in S._TERM.finditer(body):
        if m.start() != pos:
            return None
        sign = -1.0 if m.group(1) == "-" else 1.0
        c = float(m.group(2)) if m.group(2) else 1.0
        coeffs[m.group(3)] = coeffs.get(m.group(3), 0.0) + sign * c
        pos = m.end()
    for m in re.finditer(S._CONST, body):
        if m.start() >= pos:
            const += (-1.0 if m.group(1) == "-" else 1.0) * float(m.group(2))
            pos = m.end()
    if pos != len(body) or not coeffs:
        return None
    return coeffs, const


def load(report_path):
    """([Inv], n_uncompiled) from a Daikon text report."""
    invs, skipped = [], 0
    for ppt, texts in S.parse_report(report_path).items():
        p = S.norm_ppt(ppt)
        for t in texts:
            c = compile_inv(p, t)
            if c is None:
                skipped += 1
            else:
                invs.append(c)
    return invs, skipped


def rows_by_ppt(dtrace_path):
    """{normalised ppt: [row]} - samples only (declaration blocks dropped)."""
    out = {}
    for ppt, rows in S.parse_dtrace(dtrace_path, arrays=True, matched_only=True).items():
        if ppt.startswith("ppt "):
            continue
        out.setdefault(S.norm_ppt(ppt), []).extend(rows)
    return out


def violations(invs, rows):
    """[Inv] that some sample in rows contradicts."""
    bad = []
    for inv in invs:
        for r in rows.get(inv.ppt, ()):
            if inv.holds(r) is False:
                bad.append(inv)
                break
    return bad
