"""The Daikon <-> fuzzer loop: real input to the tracer, invariant checks, mapping."""
import json
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "scripts" / "fuzz"))

import invariants as I  # noqa: E402
from loop import Mapping, wrap32  # noqa: E402


def test_compile_constant_forms():
    inv = I.compile_inv("p", "x >= 600")
    assert inv.kind == "const" and inv.holds({"x": 600}) and not inv.holds({"x": 599})
    inv = I.compile_inv("p", "0 <= x")          # constant on the left is flipped
    assert inv.holds({"x": 0}) and not inv.holds({"x": -1})
    inv = I.compile_inv("p", "return one of { 400, 500, 640, 740 }")
    assert inv.holds({"return": 640}) and not inv.holds({"return": 550})


def test_compile_relations_orig_and_linear():
    inv = I.compile_inv("p", "orig(g_0x404040) < g_0x404044")
    assert inv.vars == ("orig(g_0x404040)", "g_0x404044")
    assert inv.holds({"orig(g_0x404040)": 1, "g_0x404044": 2})
    inv = I.compile_inv("p", "return - x - 100 == 0")
    assert inv.kind == "linear" and inv.holds({"return": 150, "x": 50})
    assert not inv.holds({"return": 151, "x": 50})


def test_unknown_forms_and_missing_variables_are_not_guessed():
    assert I.compile_inv("p", "x has only one value") is None   # a cross-sample claim
    assert I.compile_inv("p", "a[i] == orig(a[post(i)])") is None
    assert I.compile_inv("p", "x == 1 (mod 2)") is None
    assert I.compile_inv("p", "(x == 1 (mod 2))  ==>  (y == 2)") is None   # one side unsupported
    assert I.compile_inv("p", "x == y").holds({"x": 1}) is None


def test_sequence_forms():
    r = {"a[..]": (5, 0, 7), "i": 2, "orig(a[..])": (5, 0, 7), "s[..].off0": (3, 4), "x": 4,
         "n[..]": (1, None)}
    ok = {"size(a[]) == 3": True, "size(a[])-1 != a[i]": True, "a[i] == 7": True,
          "i < a[0]": True, "a[] == orig(a[])": True, "s[].off0 elements >= 3": True,
          "s[].off0 elements > x": False, "x in s[].off0": True, "a[] elements != null": False,
          "s[].off0 sorted by <": True, "a[9] == 1": None, "n[] elements >= 0": None}
    for text, want in ok.items():
        inv = I.compile_inv("p", text)
        assert inv is not None and inv.holds(r) is want, text


def test_unreturned_calls_are_not_checked(tmp_path):
    # Daikon learns from completed calls only, so the checker must skip an
    # ENTER whose call never returned (e.g. the program called exit()).
    dt = tmp_path / "t.dtrace"
    dt.write_text("..f():::ENTER\nthis_invocation_nonce\n1\nx\n1\n1\n\n"
                  "..f():::ENTER\nthis_invocation_nonce\n2\nx\n9\n1\n\n"
                  "..f():::EXIT0\nthis_invocation_nonce\n1\nx\n1\n1\n\n")
    rows = I.rows_by_ppt(str(dt))
    assert [r["x"] for r in rows["..f():::ENTER"]] == [1]


def test_conditional_invariants():
    inv = I.compile_inv("p", "(g_a < g_b)  ==>  (return == 1)")
    assert inv.kind == "implies"
    assert inv.holds({"g_a": 1, "g_b": 2, "return": 1})
    assert not inv.holds({"g_a": 1, "g_b": 2, "return": 0})
    assert inv.holds({"g_a": 3, "g_b": 2, "return": 0})        # condition false
    eq = I.compile_inv("p", "(x == 0)  <==>  (return == 1)")
    assert eq.holds({"x": 0, "return": 1}) and not eq.holds({"x": 1, "return": 1})


def test_mapping_learns_a_field_only_when_it_is_unambiguous():
    m = Mapping(3)
    runs = ([5, 7, 9], [6, 7, 1], [8, 7, 4], [1, 7, 2], [3, 7, 5])
    for f in runs[:4]:
        m.observe(f, {"p": [{"g": 0, "h": 7}, {"g": f[0], "h": f[1]}]})
    assert m.field("g") is None                  # 4 runs: below the 5-run minimum
    m.observe(runs[4], {"p": [{"g": 0, "h": 7}, {"g": runs[4][0], "h": 7}]})
    assert m.field("g") == 0 and m.field("orig(g)") == 0   # the unset 0 washes out
    assert m.field("h") is None                  # field 1 is always 7: one value only


def test_wrap32():
    assert wrap32(2**31) == -2**31 and wrap32(-1) == -1


def test_c_integer_parsing():
    from tracer.emulate import Tracer
    assert Tracer._parse_c_integer(b"  -42xyz") == (-42, 5)
    assert Tracer._parse_c_integer(b"0x1f", 16) == (31, 4)
    assert Tracer._parse_c_integer(b"abc") == (0, 0)


SRC = r"""
#include <stdlib.h>
int g_a, g_b;
int pick(void) { return g_a > g_b ? 1 : 2; }
int main(int argc, char **argv) {
    if (argc < 3) exit(1);
    g_a = atoi(argv[1]); g_b = atoi(argv[2]);
    return pick();
}
"""


@pytest.fixture(scope="module")
def prog(tmp_path_factory):
    pytest.importorskip("unicorn")
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("gcc not available")
    d = tmp_path_factory.mktemp("fz")
    (d / "p.c").write_text(SRC)
    subprocess.run([gcc, "-O0", "-no-pie", "-fno-stack-protector", "-o", str(d / "p.exe"),
                    str(d / "p.c")], check=True)
    return d


def _trace(d, *extra):
    out = d / "t.dtrace"
    cov = d / "t.cov"
    p = subprocess.run([sys.executable, str(REPO / "scripts" / "unicorn_dwarf.py"),
                        str(d / "p.exe"), "-o", str(out), "--start-func", "main",
                        "--tier", "10", "--coverage-out", str(cov), *extra],
                       capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    return out.read_text(), json.loads(cov.read_text())


def _samples(dt, ppt):
    """Sample blocks only (a declaration block starts with `ppt `)."""
    return [b for b in dt.split("\n\n") if b.startswith(ppt + "\n")]


def _pick_return(dt):
    return _samples(dt, "..pick():::EXIT0")[0].split("return\n")[1].split("\n")[0]


def test_e2e_argv_and_modelled_atoi_reach_the_program(prog):
    dt, cov = _trace(prog, "--model-libc", "--program-arg", "9", "--program-arg", "3")
    assert _pick_return(dt) == "1"               # 9 > 3
    dt2, cov2 = _trace(prog, "--model-libc", "--program-arg", "2", "--program-arg", "5")
    assert _pick_return(dt2) == "2"
    assert set(map(tuple, cov["edges"])) != set(map(tuple, cov2["edges"]))


def test_e2e_exit_stops_the_run(prog):
    dt, cov = _trace(prog, "--model-libc")       # argc == 1: exit(1)
    assert cov["exit"] == 1 and not _samples(dt, "..pick():::ENTER")


def test_e2e_batch_mode_traces_every_input_into_one_file(prog):
    lst = prog / "in.jsonl"
    lst.write_text('["9","3"]\n["2","5"]\n["4","4"]\n')
    dt, _ = _trace(prog, "--model-libc", "--program-args-file", str(lst))
    assert len(_samples(dt, "..pick():::ENTER")) == 3


def test_blackbox_triage_orders():
    from blackbox_eval import evaluate, first_hit
    assert first_hit([0, 2, 1], [False, True, False]) == 2 and first_hit([0], [False]) is None
    d = {"surprises": [
        {"exec": 3, "input": [1], "refuted": [["p", "x > 0", 2]]},       # young belief
        {"exec": 5, "input": [2], "refuted": [["p", "y > 0", 4]]},
        {"exec": 9, "input": [3], "refuted": [["p", "z > 0", 150], ["p", "w", 1]]}]}
    r = evaluate(d, [False] * 8 + [True, False], [False, False, True], round_len=100)
    assert r["triage_chrono"] == 2 and r["triage_age"] == 0 and r["triage_old"] == 0
    assert r["old_surprises"] == 1 and r["detected"]
    assert r["random_triage"] == 9 / 2                  # (n - r) / (r + 1)


SRC_STDIN = r"""
#include <stdio.h>
#include <ctype.h>
int count(char *s) { int n = 0; while (*s) { if (isalnum(*s)) n++; s++; } return n; }
int main(int argc, char **argv) {
    char buf[16];
    int total = 0;
    while (fgets(buf, sizeof buf, stdin)) { total += count(buf); fputc(buf[0], stdout); }
    fprintf(stdout, "|%d %s|\n", total, argc > 1 ? argv[1] : "-");
    return 0;
}
"""


@pytest.fixture(scope="module")
def prog_stdin(tmp_path_factory):
    pytest.importorskip("unicorn")
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("gcc not available")
    d = tmp_path_factory.mktemp("fs")
    (d / "p.c").write_text(SRC_STDIN)
    subprocess.run([gcc, "-O0", "-std=c89", "-no-pie", "-fno-stack-protector", "-w",
                    "-o", str(d / "p.exe"), str(d / "p.c")], check=True)
    return d


def test_e2e_stdin_fgets_isalnum_and_stdout_match_native(prog_stdin, tmp_path):
    import runner
    exe = str(prog_stdin / "p.exe")
    # the second line is longer than the 16-byte buffer: fgets splits it
    x = {"argv": ["-?"], "stdin": "a b!\nxyz0123456789abcdef\n%%\n"}
    native = subprocess.run([exe, *x["argv"]], input=x["stdin"].encode(),
                            capture_output=True).stdout.decode()
    _e, dt, ex, out = runner.trace_one(exe, x, str(tmp_path), with_stdout=True)
    assert out == native and ex is None
    assert "|21 -?|" in out                      # 2 + 19 alphanumerics; "-?" is not a flag


def test_string_havoc_stays_within_limits():
    import random
    from loop import StrFuzzer
    f = StrFuzzer("x", [{"argv": ["ab", "c"], "stdin": "line\n"}], "covinv",
                  random.Random(3), "/tmp")
    for _ in range(500):
        y = f.havoc(f.rng.choice(f.corpus))
        assert len(y["argv"]) <= f.MAX_ARGC and len(y["stdin"]) <= f.MAX_STDIN
        assert all(len(a) <= f.MAX_ARG for a in y["argv"])
        f.corpus.append(y)
    assert len({json.dumps(c) for c in f.corpus}) > 400


SRC_CMP = r"""
#include <stdio.h>
int check(char *s) {
    if (s[0] == '[' && s[1] == '^') return 2;   /* a two-character operator */
    if (s[0] == '[') return 1;
    return 0;
}
int main(int argc, char **argv) { putchar('0' + check(argv[1])); putchar('\n'); return 0; }
"""


@pytest.fixture(scope="module")
def prog_cmp(tmp_path_factory):
    d = tmp_path_factory.mktemp("cmp")
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("gcc not available")
    (d / "p.c").write_text(SRC_CMP)
    subprocess.run([gcc, "-O0", "-no-pie", "-fno-stack-protector", "-w",
                    "-o", str(d / "p.exe"), str(d / "p.c")], check=True)
    return d


def test_cmplog_records_the_input_byte_and_its_constant(prog_cmp, tmp_path):
    import runner
    exe = str(prog_cmp / "p.exe")
    _e, _dt, _ex, cmps = runner.trace_one(exe, {"argv": ["[a"], "stdin": ""},
                                          str(tmp_path), with_cmps=True)
    pairs = {(a & 0xFF, b & 0xFF) for _pc, _sz, a, b in cmps}
    assert (ord("a"), ord("^")) in pairs           # the byte after '[' vs '^'


def test_input_to_state_writes_the_compared_constant(prog_cmp, tmp_path):
    """End to end: from '[a', one input-to-state step reaches the branch that
    needs '[^', which random single-character mutation rarely builds."""
    import random
    import runner
    from loop import StrFuzzer
    exe = str(prog_cmp / "p.exe")
    f = StrFuzzer(exe, [{"argv": ["[a"], "stdin": ""}], "covinv", random.Random(0), str(tmp_path))
    x = {"argv": ["[a"], "stdin": ""}
    _e, _dt, _ex, cmps = runner.trace_one(exe, x, str(tmp_path), with_cmps=True)
    cands = f.i2s_candidates(x, cmps)
    assert {"argv": ["[^"], "stdin": ""} in cands
    out = [runner.trace_one(exe, y, str(tmp_path), with_stdout=True)[3] for y in cands]
    assert "2\n" in out


def test_input_to_state_candidates():
    import random
    from loop import StrFuzzer
    f = StrFuzzer("x", [{"argv": ["a"], "stdin": ""}], "covinv", random.Random(0), "/tmp")
    x = {"argv": ["a$x", "b"], "stdin": "q\n"}
    c = f.i2s_candidates(x, [
        [0x10, 1, ord("x"), 0],              # x vs end of string: the argument ends there
        [0x20, 4, ord("q"), ord("b")],       # a char widened to 4 bytes
        [0x30, 4, 0xFFFFFF80, ord("z")],     # sign-extended 0x80: not text, skipped
        [0x40, 4, 100000, 7],                # not input-shaped
    ])
    assert {"argv": ["a$", "b"], "stdin": "q\n"} in c
    assert {"argv": ["a$x", "b"], "stdin": "b\n"} in c
    assert {"argv": ["a$x", "q"], "stdin": "q\n"} in c   # the other direction
    assert len(c) == len({json.dumps(y, sort_keys=True) for y in c}) == 3
    assert f.i2s_candidates(x, [[0x10, 1, ord("x"), 0]]) == []   # never proposed twice
