"""Black-box self-training: does the loop's surprise log point at the bug?

Setting: there is NO reference. The loop (config `loop`) runs directly on a
binary vN and learns invariants from vN's own traces only. Every input that
refutes a belief the model held is logged as a SURPRISE (loop.py), with the age
of each refuted invariant (runs since Daikon first reported it). From inside the
black box a surprise is either a bug or intended behaviour the model had not
seen yet; a human (or a later stage) would triage the log.

This script scores those logs for EVALUATION ONLY, with the SIR reference v0:
    revealing input   native stdout of vN differs from v0 on it (both stable
                      over 3 runs; unstable = undefined behaviour, excluded)
    detection         some surprise is a revealing input
    triage cost       surprises inspected before the first revealing one,
                      (a) in time order, (b) oldest broken belief first,
                      (c) as (b) but only surprises that broke a belief that
                          survived at least one re-learning round
    enrichment        P(revealing | surprise) / P(revealing | executed input)
    random triage     expected inspections before a hit when picking executed
                      inputs at random: (n - r) / (r + 1)
v0 itself is the control: every surprise there is intended behaviour, so its
log size is the pure triage noise.

Usage:
    python3 scripts/fuzz/blackbox_eval.py --versions DIR --runs DIR --out OUT.json
(--runs DIR holds vN/<config>_0.json per version; inputs are argv lists or
{"argv", "stdin"} objects.)
"""
import argparse
import json
import multiprocessing as mp
import os
import statistics
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fault_eval as FE  # noqa: E402
import runner  # noqa: E402


REPEATS = 3


def _native(job):
    """stdout, or None when it is not stable over REPEATS runs: tcas reads out of
    bounds for some inputs (undefined behaviour), so its output can depend on
    the memory layout of the run. Such inputs never count as revealing."""
    exe, x = job
    argv, stdin = runner.split_input(x)
    data = stdin.encode("latin-1") if stdin is not None else None
    outs = {subprocess.run([exe, *argv], input=data, capture_output=True,
                           timeout=10).stdout for _ in range(REPEATS)}
    return outs.pop() if len(outs) == 1 else None


def outputs(exe, inputs, pool):
    return pool.map(_native, [(exe, x) for x in inputs], chunksize=32)


def max_age(s):
    return max(a for _p, _t, a in s["refuted"])


def first_hit(order, rev):
    """Number of items inspected before the first revealing one (None: never)."""
    for k, i in enumerate(order):
        if rev[i]:
            return k
    return None


def evaluate(d, rev_exec, rev_surp, round_len):
    S = d["surprises"]
    n, r = len(rev_exec), sum(rev_exec)
    chron = list(range(len(S)))
    by_age = sorted(chron, key=lambda i: (-max_age(S[i]), S[i]["exec"]))
    old = [i for i in by_age if max_age(S[i]) >= round_len]
    rs = sum(rev_surp)
    return {
        "executed": n, "revealing_executed": r, "surprises": len(S),
        "revealing_surprises": rs,
        "old_surprises": len(old), "revealing_old_surprises": sum(rev_surp[i] for i in old),
        "detected": rs > 0,
        "triage_chrono": first_hit(chron, rev_surp),
        "triage_age": first_hit(by_age, rev_surp),
        "triage_old": first_hit(old, rev_surp),
        "first_revealing_exec": next((S[i]["exec"] for i in chron if rev_surp[i]), None),
        "first_revealing_executed_at": next((k + 1 for k, v in enumerate(rev_exec) if v), None),
        "p_rev_surprise": rs / len(S) if S else None,
        "p_rev_executed": r / n if n else None,
        "random_triage": (n - r) / (r + 1) if r else None,
        "edges": d.get("edges"), "final_invariants": len(d.get("final_invariants") or []),
        "trusted": len(d.get("trusted") or []),
    }


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--versions", required=True)
    p.add_argument("--runs", required=True)
    p.add_argument("--round", type=int, default=100)
    p.add_argument("--config", default="loop", help="result file <config>_0.json")
    p.add_argument("--procs", type=int, default=4)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    v0 = os.path.abspath(os.path.join(a.versions, "v0.exe"))
    res = {}
    with mp.Pool(a.procs) as pool:
        for v in FE.version_names(a.versions):
            f = os.path.join(a.runs, v, f"{a.config}_0.json")
            if not os.path.exists(f):
                continue
            d = json.load(open(f))
            vexe = os.path.abspath(os.path.join(a.versions, v + ".exe"))
            ex = d["executed"]
            surp = [s["input"] for s in d["surprises"]]
            o_v, o_0 = outputs(vexe, ex + surp, pool), outputs(v0, ex + surp, pool)
            rev = [x is not None and y is not None and x != y for x, y in zip(o_v, o_0)]
            r = evaluate(d, rev[:len(ex)], rev[len(ex):], a.round)
            r["distinct_outputs"] = len(set(o_v[:len(ex)]) - {None})
            r["unstable_inputs"] = sum(x is None or y is None for x, y in zip(o_v, o_0))
            res[v] = r
            print(f"{v:4s} surprises {r['surprises']:4d} (old {r['old_surprises']:3d})  "
                  f"rev exec {r['revealing_executed']:4d}  rev surp {r['revealing_surprises']:3d}  "
                  f"triage chrono/age/old {r['triage_chrono']}/{r['triage_age']}/{r['triage_old']}  "
                  f"random {r['random_triage']}", flush=True)
    faulty = {v: r for v, r in res.items() if v != "v0"}
    reach = [r for r in faulty.values() if r["revealing_executed"]]
    det = [r for r in faulty.values() if r["detected"]]

    def med(key, rows):
        xs = [r[key] for r in rows if r[key] is not None]
        return statistics.median(xs) if xs else None

    enr = [r["p_rev_surprise"] / r["p_rev_executed"] for r in det if r["p_rev_executed"]]
    summary = {
        "versions": len(faulty),
        "fuzzer_executed_a_revealing_input": len(reach),
        "detected_by_a_surprise": len(det),
        "detected_by_an_old_surprise": sum(1 for r in faulty.values()
                                           if r["revealing_old_surprises"]),
        "median_triage_chrono": med("triage_chrono", det),
        "median_triage_age": med("triage_age", det),
        "median_triage_old": med("triage_old", [r for r in det if r["triage_old"] is not None]),
        "median_random_triage": med("random_triage", det),
        "median_surprises": med("surprises", list(faulty.values())),
        "median_enrichment": statistics.median(enr) if enr else None,
        "control_v0": res.get("v0"),
    }
    json.dump({"summary": summary, "per_version": res}, open(a.out, "w"), indent=1)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
