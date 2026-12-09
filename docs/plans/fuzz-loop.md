# The Daikon ↔ fuzzer loop: each feeding the other, measured

Status: **built and measured (2026-11-19)** on the SIR `tcas` subject: the reference
program, its 41 seeded-fault versions, and its 1,608-test universe.

## Result in one paragraph

Fuzzing makes Daikon's invariants trustworthy: the invariant oracle's false-alarm
rate on the correct program falls from **98% to 0%**. The fall comes from
inputs the loop chose *because* Daikon's invariants said they were informative. A
coverage-guided fuzzer with the same budget keeps 15 inputs, and its invariants
still false-alarm on 95–98% of tests.

Daikon gives the fuzzer an oracle for bugs that never crash. Coverage-guided
fuzzing reports **0** of the 41 faults. With the loop's invariants it surfaces
real output failures in **9–13 of 41** versions within 300 runs, with no
reference binary at check time, 0 false alarms, and every alarm a genuine
behaviour change.

Two things did **not** pan out:
- **Invariant-guided mutation** is not reliably faster at finding faults than
  plain coverage once both have the oracle (sign test p = 0.58 over two
  repetitions).
- **Conditional invariants** find more faults (29–30 of 41), but only with
  replay on the reference, and then plain differential testing (35 of 41) beats
  them.

**Without any reference** (the loop trained only on each faulty binary's own
traces), a logged surprise was a real failure in **35 of 41** versions. The log
itself is as long on the correct program as on faulty ones. Ranking it by the
age of the broken belief, however, finds the failure after a median of **9**
inspections, against 26 in time order and 34 for a random executed input. See
"Black-box self-training" below.

**On a bigger program (SIR `replace`, 563 lines, string input)** the picture
is more modest. In 1,000 runs the fuzzer executed a revealing input in only
**16 of 32** versions; the full 5,542-test SIR suite reveals 31. Where a
revealing input was executed, a surprise caught it in **13 of 16**. Ranking by
age did **not** beat time order (7 wins, 6 losses). The bottleneck on
`replace` is reaching the fault, not noticing it. See "Black-box on `replace`".
Adding Redqueen-style input-to-state mutation raised coverage in 31 of 32
versions. It reached the four faults behind `[^` and `$`, but net reach went
only from 16 to 20 and detection from 13 to 15. That is one trial, not yet
distinguishable from noise.

## What was built

**Tracer (flag-gated; all 498 existing tests pass unchanged without the flags):**
- `--program-arg ARG` (repeatable): a real `argv`/`envp` written above the
  initial stack.
- `--model-libc`: `atoi`/`atol`/`strtol*`/`strlen` are computed from emulated
  memory, and `exit`/`_exit`/`abort` stop the run. Before this, every libc call
  was skipped with RAX = 0 ("empty, equal, zero"), which steered the program down
  paths it never takes.
- `--coverage-out PATH`: the basic-block edges of the binary's own code, for the
  fuzzer.
- `--program-args-file PATH`: many inputs traced into **one** dtrace (one
  evidence pool, one schema), because Daikon rejects files that declare a
  program point differently, and per-run type inference can.
- **Fidelity check on `tcas`:** every program point gets the same call counts
  and return values as under Kvasir running the real program.

**Loop (`scripts/fuzz/`):**
- `runner.py`: the tracer runs resident in-process, 42 ms per input against
  about 1.2 s as a subprocess. Also batch traces and Daikon runs, optionally
  with splitting conditions.
- `invariants.py`: compiles Daikon's scalar invariant forms (constants, one-of,
  relations, linear, and the implications `(A) ==> (B)`) into checks on a trace;
  it never guesses at a form it can't evaluate.
- `loop.py`: the fuzzer, AFL-style havoc over integer fields, in these
  configurations:
  - `blind`: mutates the seeds, no feedback.
  - `cov`: keeps inputs that reach a new edge.
  - `covinv`: `cov`, plus Daikon re-learning invariants every 100 runs from the
    corpus. It also keeps inputs that violate a live invariant, and uses
    invariant-guided mutations: invariant constants, and inputs built to break
    an invariant on the input field its variable is learned to come from.
  - `loop`: `covinv`, plus a **challenge phase** in the last 40% of the budget.
    Every invariant gets inputs built to break it; refuted ones are dropped and
    their refuting inputs kept, and Daikon re-learns. Survivors of a direct
    challenge are **trusted**.
  - `loopcond`: `loop`, with Daikon also given splitting conditions taken from
    what the fuzzing refuted (`splitters.py`), so it reports conditional
    invariants.

  Its **variable → input field map** is learned from the traces alone: a
  variable that, in every run, held that field's integer at some program point.
  No DWARF is used; the map finds all 12 `tcas` fields.
- `fault_eval.py`: invariants learned on the reference v0, then checked on the
  1,608 universe tests for v0 and all 41 faulty versions. Native outputs and
  traces are cached.
- `fault_hunt.py`: fuzz each faulty version for 300 runs with the invariants as
  oracle. A violation counts only if the same input does not violate that
  invariant on v0, and is a **failure** if native outputs differ.

Ground truth (native stdout, and v0's traces) is used only to score, never by the
loop.

## Fuzzer → Daikon: invariants learned on v0, judged on the 1,608-test universe

| invariants trained on (budget 1,000 runs, 5 trials) | training inputs | false alarms on v0 | faults flagged |
|---|---|---|---|
| the 2 seeds | 2 | 1,576 (98%) | 41/41 (flags everything) |
| `cov` corpus | 14–15 | 1,535–1,576 | 41/41 (flags everything) |
| `blind`, every run executed | 1,000 | 0–29 | 14–27 |
| `cov`, every run executed | 1,000 | 1–304 | 12–37 |
| **`loop` corpus** | 107–145 | **0** in 4 of 5 trials, 6 in one | **10–16** |
| `covinv` corpus (same, no challenge phase) | 108–144 | **0** in 5 of 5 | 10 |

Notes on the table:
- Restricting the `loop` oracle to its trusted invariants (49–57 of them) keeps
  exactly the same alarms.
- On faulty versions, **100% of alarms are genuine behaviour changes**: the
  traced values differ from v0's on that test. 9–12% also change the program's
  output; the rest are infected states that never propagate to it.
- The faults flagged are the ones Daikon's unconditional grammar can see:
  v5, v6, v10, v11, v12, v15, v26, v27, v33, v34. The misses change boolean
  conditions (`>=` vs `>`) whose effect "returns 0 or 1" cannot express.

**The loop at work** (corpus prefixes of one trial, in the order the loop kept
them):

| inputs kept | 2 | 25 | 50 | 75 | 100 | 142 |
|---|---|---|---|---|---|---|
| `loop` invariants' false alarms | 1,576 | 1,522 | 1,232 | 754 | 255 | **0** |

`cov` stops keeping inputs at 15, at 1,535 false alarms.

**Why it works.** Almost every false alarm came from `x != y` and `x != 0`
invariants. A fuzzer with random 32-bit values essentially never makes two fields
equal, but the real tests do so constantly (flags set to 0/1, equal altitudes).
The loop's challenge mutations target those invariants directly, setting `x = y`
on the learned fields. Before the field map worked, `covinv` still had 1–101
false alarms per trial; afterwards it had 0.

## Daikon → fuzzer: hunting faults in each version (300 runs, from v0's corpus)

| oracle / strategy | output failures found (of 41) | median runs to failure | reference runs |
|---|---|---|---|
| coverage-guided, no invariants | **0** (no fault crashes) | — | 0 |
| loop's trusted invariants, coverage-guided (3 oracles) | **9–13** | 21–50 | only on violations |
| loop's trusted invariants, invariant-guided (3 oracles) | 11–13 | 8–53 | only on violations |
| conditional invariants, coverage-guided (2 repetitions) | 29–30 | 21–32 | 2,343 |
| conditional invariants, invariant-guided (2 repetitions) | 29 | 23–24 | 2,887 |
| *differential testing (v0 run on every input)* | *35* | *21* | *3,214* |

- **Speed of guidance.** Over the versions both strategies cracked, guided was
  faster on 18 vs 7 in repetition 1 but on 10 vs 16 in repetition 2. Pooled,
  28 vs 23, sign test p = 0.58: **no reliable speed-up**.
- **Conditional invariants and replay.** Alone, their false-alarm rates on v0
  are 43–46%; adding a Daikon-directed equality sweep and requiring 300
  supporting samples still leaves 9% with 33 of 41 flagged. They are usable only with replay on v0, and then they cost about as
  many reference runs as differential testing while finding fewer faults.
  Differential testing is the better tool whenever the reference can be run on
  every input. The plain loop oracle needs no reference at check time.

## Black-box self-training: no reference anywhere (2026-12-07)

From outside the box, a bug and intended behaviour look the same. So here the
loop runs **directly on each faulty version vN**, learning only from vN's own
traces; v0 is not used anywhere in the loop. Every input that refutes a belief
the model held is logged as a **surprise**, together with each refuted
invariant's **age**: the runs since Daikon first reported it. The surprise log
is what a person, or a later stage, would triage.

Scoring is for evaluation only (`blackbox_eval.py`). An input is *revealing*
when the native stdout of vN differs from v0's. Inputs whose output is not
stable over 3 runs are excluded. tcas reads out of bounds for some inputs
(`Alt_Layer_Value = -32`), so its output there depends on memory layout. Before
this exclusion, v0 appeared to "differ from itself" on one input. The
correct program v0 gets the same treatment as a **control**: every surprise on
it is intended behaviour.

Setup: `loop`, 1,000 runs, the same 2 seeds and RNG for every version, one
trial each.

| | result |
|---|---|
| fuzzer executed a revealing input | 38 / 41 versions (v17–v19 never) |
| **a surprise was a revealing input** | **35 / 41** (32 by a surprise on a belief ≥ 100 runs old) |
| surprises per run | v0 (control) **134**; faulty versions 94–134, median 122 |
| P(revealing \| surprise) / P(revealing \| executed) | median **1.5×** |

Surprises inspected before the first revealing one, over the 35 versions where
a surprise was revealing:

| triage order | median | revealing in the first 5 / 10 / 20 |
|---|---|---|
| time order | 26 | 1 / 6 / 16 |
| random order of the log (expected) | 17 | — |
| random executed input (expected) | 34 | — |
| **oldest broken belief first** | **9** | **14 / 19 / 23** |
| oldest first, only beliefs ≥ 100 runs old | 6.5 (32 versions) | — |

Oldest-first beats time order on 26 versions and loses on 8 (sign test
p = 0.003).

**Reading.**
- **The self-trained model does notice the bug when the fuzzer reaches it.**
  It did so in 35 of the 38 versions where a revealing input was executed. The
  3 misses (v7, v8, v30) executed only 1–4 such inputs.
- **The size of the surprise log says nothing about whether there is a bug.**
  The correct program produced *more* surprises (134) than the median faulty
  one (122). Most surprises are the model learning normal behaviour, which is
  why time order is worse than random: the earliest surprises refute beliefs
  that are only a few runs old.
- **The useful signal is the age of the broken belief.** An input that breaks
  something that held for hundreds of runs is unusual. Ranking by that puts a
  real failure in the first 10 surprises for 19 of 35 versions. For a
  black-box target this is the practical form of "bug or intended?": the loop
  cannot decide, but it can rank, and the ranking is about 2–4× cheaper to
  triage than reading the log in order or sampling inputs.
- **Enrichment is modest (1.5×).** Surprise inputs are kept and mutated, so
  revealing inputs cluster after the first one. The ranking, not the log as a
  whole, is what concentrates them.
- **"How far it got"** barely varies on tcas: 127–141 edges and 3–4 distinct
  outputs for every version, saturated well before 1,000 runs. This subject
  cannot show expansion; a larger one is needed for that.
- One trial per version. Results with more trials, or on another subject, may
  shift the medians.


## Black-box on `replace`: a bigger program (2026-12-08)

`replace` (SIR) is a pattern substitution tool of 563 lines: `replace PAT SUB < text`.
It has 32 seeded-fault versions and a 5,542-test universe. Its input is strings on
argv plus stdin, and its behaviour depends on a small pattern language: `[..]`, `[^..]`,
`*`, `?`, `%`, `$` and the escape `@`.

What had to be built first:
- **Tracer.** It now models `fgets`, which reads the program's stdin from a file
  (`--program-stdin`). It also models `isalnum` and `__ctype_b_loc`; the latter
  serves a glibc-layout table, because `<ctype.h>` macros index it directly. It
  also models `fputc`/`putchar`/`fwrite`/`fprintf`/`puts`/`fputs`, which capture
  stdout. In emulation, 299 of 300 universe tests printed the same output as
  native. The one exception hit the instruction cap, which is now 2M.
- **Build.** `-std=c89`: under gnu89 the program's own `getline` clashes with glibc's
  declaration.
- **String fuzzer** (`StrFuzzer`). It mutates argv strings and stdin: insert,
  delete, replace, duplicate, swap and splice, over an alphabet that includes the
  pattern metacharacters. Invariant constants are inserted as characters. The
  config is `covinv`: relearn every 100 runs, keep violating inputs, mutate guided
  by invariants. It has no challenge phase, because that phase needs integer fields.
- **Sequence invariants.** 84% of Daikon's beliefs on `replace` are about arrays,
  such as `size(lin[])`, `pat[] elements >= 0` and `x in a[]`. The checker
  originally skipped them, so the first run logged only 26 surprises per version.
  The checker now compiles these forms (1,871 of 2,042 beliefs). It also drops
  calls that never returned, as Daikon does: `main` exits rather than returning,
  and checking its unmatched ENTER broke beliefs Daikon never formed. With both
  fixes, no belief is violated on its own training data.

Setup and scoring are as for tcas: 1,000 runs per version, the same 3 seeds and RNG,
one trial each. `blackbox_eval.py` judges inputs on native stdout against v0, stable
over 3 runs.

| | result |
|---|---|
| SIR universe reveals the fault (native, any of 5,542 tests) | 31 / 32 (v32 never) |
| fuzzer executed a revealing input | **16 / 32** |
| **a surprise was a revealing input** | **13 / 16** reached (13 / 32 overall); all 13 by an old belief |
| surprises per run | v0 (control) **165**; faulty versions 157–221, median 166.5 |
| P(revealing \| surprise) / P(revealing \| executed) | median 1.5× |
| edges at 1,000 runs | 328–375 (tcas: 127–141) |

Surprises inspected before the first revealing one, over the 13 detected versions:

| triage order | median | revealing in the first 5 / 10 / 20 |
|---|---|---|
| time order | 16 | 2 / 2 / 7 |
| random order of the log (expected) | 42.5 | — |
| **oldest broken belief first** | 18 | 2 / 4 / 7 |

Oldest-first wins on 7 versions and loses on 6 (sign test p = 1.0). There is
no ordering effect.

**Reading.**
- **Reach is the bottleneck.** Half the faults were never executed, though the
  SIR suite reveals all but one, often in 2–5% of its tests. For example, v14,
  v18, v24 and v31 sit in the `[^..]` (negated class) and `$` (end of line)
  branches of `omatch`. Of 1,000 fuzzer inputs, **none** had a pattern containing
  `[^` or ending in `$`, and 0.2% contained `?`. In the SIR suite those shares are
  34%, 8% and 35%. Character-level mutation rarely writes a two-character
  operator in the right place. Coverage was still climbing slowly at 1,000 runs
  (318 edges at run 100, 355 at run 903). That is unlike tcas, which saturated
  early.
- **The oracle part works as on tcas.** When the fault was executed, a broken
  belief flagged it in 13 of 16 versions. The 3 misses (v17, v21, v23) executed
  1–5 revealing inputs. Every surprise that detected a fault broke a belief at
  least 100 runs old.
- **Age ranking did not carry over.** On `replace`, the oldest beliefs are often
  coincidences between buffer contents and indices. In v8, all 30 top-ranked
  surprises broke array beliefs, the oldest being `size(arg0[]) != arg3[arg1]`
  in `putsub` and `g_0x405050 in arg1[]` in `change`. Any new text can break
  them, so "old and broken" picks out new text as often as wrong behaviour. Time order (median 16) and age order (18) both beat a random
  pass over the log (42.5).
- **Identical runs mean identical logs.** Versions whose fault was never reached
  (for example v2, v6, v7, v14) produced exactly v0's 165 surprises: same seeds,
  same RNG, same behaviour. The log does not tell a correct program from an
  unreached fault.
- One trial per version. v28 and v30 behaved identically under the fuzzer,
  although the SIR suite tells them apart (142 vs 284 revealing tests).

Next step suggested by this run: give the fuzzer token-level operators for
inputs made of a small language. These would insert `[^x]`, `x*`, `%` and `$` as
units, learned from the corpus rather than hand-written per subject. Then
re-measure reach.


### Input-to-state mutation on `replace` (2026-12-09)

This follows from the reach problem above. It is Redqueen-style input-to-state
mutation (AFL++ calls it CmpLog), chosen because it is generic and needs only
the binary:
- **Tracer** (`--cmplog`): records both operand values of every `cmp` in the
  binary's own code.
- **Fuzzer** (`--i2s`): when an input is kept, wherever a compared operand
  equals bytes of that input, writes the other operand there. That gives one
  candidate per (comparison, position). Comparison sites tried least often go
  first, at most 8 per kept input. A 0 written into an argument ends it. Half
  of the runs are taken from this queue while it is non-empty, and every
  candidate counts against the same 1,000-run budget.
- On the pattern `[a` it logs `'a'` vs `'^'` at the negated-class check and
  proposes `[^`.

Same seeds, budget and scoring as above; one trial per version. Baseline is
the `covinv` run above.

| | baseline | input-to-state |
|---|---|---|
| edges at 1,000 runs (median) | 352 | **370** (higher in 31 / 32 versions) |
| patterns with `[^` / ending in `$` / with `?` (v0, of 1,000) | 0 / 0 / ~2 | 42 / 45 / 113 |
| fuzzer executed a revealing input | 16 / 32 | **20 / 32** (gained v1, v14, v18, v22, v24, v26, v31; lost v12, v20, v21) |
| a surprise was a revealing input | 13 / 32 | **15 / 32** (gained 7, lost 5: v8, v9, v11, v12, v20) |
| surprises on v0 (control) | 165 | 218 |
| triage, oldest-first vs time order | 7 wins / 6 losses | 6 / 8 (p = 0.79) |

**Reading.**
- **It does what it was built for.** It builds the two-character operators and
  the end-of-pattern `$`, and coverage rises in every version but one. It
  reached exactly the faults in the `[^..]` and `$` branches of `omatch` that
  the baseline never executed: v14, v18, v24 and v31. All four were then flagged
  by a surprise.
- **The net gain is modest, and one trial cannot separate it from noise.** Reach
  is up 4 (7 gained against 3 lost; sign test p = 0.34) and detection up 2. The
  losses look like trajectory variance: a different run, plus half the budget
  going to input-to-state, leaves less havoc elsewhere. In v12 the baseline ran
  38 revealing inputs and this run none. More trials of both configurations are
  needed before calling the gain real.
- **Triage is unchanged.** Neither order wins. Old beliefs still mostly concern
  buffer contents, as above.
- **A longer log is again not a fault signal.** The control's log grew with
  coverage (165 → 218).

## Reading (reference-based results above)

- **Real, measured improvement in both directions, and it is the feedback that
  causes it.**
  - Daikon's invariants decide which inputs the fuzzer keeps and builds:
    violation feedback and targeted challenges.
  - Those inputs make Daikon's invariants trustworthy: 98% → 0% false alarms.
  - The trustworthy invariants are an oracle the fuzzer did not have: 0 → 9–13
    real failures, with 0 false alarms and no reference.
- **What did not help:** invariant-guided mutation for speed, and conditional
  invariants without a reference.
- **The ceiling is Daikon's grammar.** The 28–31 faults the plain oracle misses
  change boolean logic. Recovering them reference-free needs conditional
  invariants that fuzzing can make as trustworthy as the plain ones. That has
  not been reached: the fuzzer's input distribution still differs from the real
  tests'.

## Limits

- **Two subjects.** `tcas` is small and saturates coverage in under 100 runs.
  `replace` does not saturate, but only the black-box experiment was run on it.
  The tcas black-box numbers predate the sequence-invariant checker and were not
  re-run with it.
- **The fault versions are SIR's seeded faults**, not real bugs.
- **Mutation is character-level for strings** and field-level for integers. Neither knows the input language.

## Reproduce

```
gcc -gdwarf-3 -fno-stack-protector -fcommon -std=gnu89 -no-pie -o versions/vN.exe tcas.c   # v0..v41 from SIR
python3 scripts/fuzz/loop.py versions/v0.exe --seeds SEEDS --config loop --budget 1000 --trials 5 --out train
python3 scripts/fuzz/fault_eval.py --versions versions --universe universe --cache cache \
    --train train/loop_*.json --sets corpus,trusted --out score.json
python3 scripts/fuzz/fault_hunt.py --versions versions --loop-result train/loop_0.json --budget 300 --out hunt.json
# black-box self-training: the loop on each version alone, then score its surprise log
python3 scripts/fuzz/loop.py versions/vN.exe --seeds SEEDS --config loop --budget 1000 --trials 1 --out bb/vN
python3 scripts/fuzz/blackbox_eval.py --versions versions --runs bb --out bb/eval.json
# replace: string inputs (argv + stdin), c89 build
gcc -gdwarf-3 -fno-stack-protector -fcommon -std=c89 -no-pie -w -o rversions/vN.exe replace.c
python3 scripts/fuzz/loop.py rversions/vN.exe --seeds scripts/fuzz/replace_seeds.jsonl --config covinv --budget 1000 --trials 1 --out rbb/vN
python3 scripts/fuzz/blackbox_eval.py --versions rversions --runs rbb --config covinv --out rbb/eval.json
# + input-to-state mutation
python3 scripts/fuzz/loop.py rversions/vN.exe --seeds scripts/fuzz/replace_seeds.jsonl --config covinv --i2s --budget 1000 --trials 1 --out ri2s/vN
python3 scripts/fuzz/blackbox_eval.py --versions rversions --runs ri2s --config covinv-i2s --out ri2s/eval.json
```

Seeds are `scripts/fuzz/tcas_seeds.jsonl`. The SIR copy used is
`github.com/agroce/fuzz_tcas` (`tcas/versions.alt`, `tcas/testplans.alt/universe`).
