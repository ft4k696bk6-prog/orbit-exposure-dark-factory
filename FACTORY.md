# Orbit factory

## Set up the seats

In Band Desktop create a room and three distinct coding-agent seats. Load the original mandates in `mandates/` into their corresponding seats. Use **OpenCode**, **AMD Token Lab Global** (hosted), model **`amd-tokenlab/Qwen3.8-27B`**, effort **none**, for all three. Give every seat its own work/check directory, point them at one local Git result repository, and keep provider credentials outside the repository. Confirm reciprocal direct @mentions before dispatch. Allow the check runner to wait for long commands; give the lead a shared isolated Docker check slot.

- **Orbit Lead:** owns scope, hands the requirements to the builder, schedules review, and freezes the exact accepted revision.
- **Orbit Builder:** sole writer to the active stage; sends back a commit, evidence and uncertainties.
- **Orbit Reviewer:** derives an independent check from the spec; runs it against that exact revision and returns a verdict, not a patch.

## Dispatch and protect the result

Give the lead the stage objective, specification, shared checkout and acceptance criteria. The lead sends a self-contained assignment by direct mention. The builder commits and replies with SHA and evidence. The lead shares the exact SHA with the reviewer. On rejection, the lead sends the observed behaviour back and has the reviewer recheck the replacement revision. Freeze accepted stages and carry their code forward into a new folder. One writer and one shared check at a time kept concurrent seats from changing the revision while it was being reviewed.

## One bad result the factory caught

A newer inventory scan could change the version a deployment was running without refreshing the version shown on its still-open advisory exposure. The reviewer spotted the mismatch. The builder corrected the reconciliation in Stage 1, and the reviewer accepted the replacement revision `152e0f9` after checking the fix. The independent record reports 208/208 smoke and 14/14 deep checks for that revision; these are the factory's checks, not a competition ranking.

## Preserve the stage history

The Stage 3 revision (`381c871`) and the Stage 4 revision (`f1893f0`) descended independently from the Stage 2 baseline (`6f3047e`). The private package preserves both histories instead of rewriting one as the continuation of the other. The recorded Stage 4 public sample check passed 7/8, 9/12, 5/6 and 5/6 across the four suites. This is separate from the reviewer’s in-room checks and the organizers’ final evaluation.

## Measured time and model usage

The committed Stage 1 revision was recorded at 04:22 CET on Dec 17; Stage 2 at 11:03 CET. The first metered OpenCode session began at 00:04 CET. Those are Stage 1 and 2 milestones from the factory logs and Git, not the end of the run or the organizer’s delivery-time metric. The first and last text messages from a seat in the original room export were 23 h 03 min 38 s apart.

Recorded usage below covers the full Orbit room work, including later-stage work; it is not a per-stage breakdown. Token figures come from the dedicated OpenCode session stores. Cache reads are listed separately. Estimated model spend is the value recorded by OpenCode, not an invoice.

| Seat | Input | Output | Cache reads | Estimated USD |
|---|---:|---:|---:|---:|
| Lead | 2,417,012 | 600,280 | 231,462,604 | 0.288639 |
| Builder | 2,114,978 | 724,842 | 223,160,015 | 0.280975 |
| Reviewer | 1,515,323 | 464,478 | 132,333,337 | 0.178183 |
| **Total** | **6,047,313** | **1,789,600** | **586,955,956** | **0.747797** |

The organizer's `harness usage` export only supports Claude Code and Codex session logs. No seat used those harnesses, so the generated `usage.json` contains zero supported sessions. The table above records actual usage of the OpenCode seats instead. Actual provider billing was not verified.
