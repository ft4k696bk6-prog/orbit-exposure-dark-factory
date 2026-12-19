# Orbit: a three-agent factory for Exposure

**Team:** Orbit · Kacper Bernecki  
**Track:** Starfield × BAND Dark Factory · Exposure  
**Package scope:** Stages 1–4.

Exposure tracks deployed software, matches it to published advisories and proposes daily updates within a limited maintenance budget. Stage 1 covers deployment scans, advisory matching and a daily plan. Stage 2 adds multiple package ecosystems, grouped maintenance slots and a browser dashboard. Stage 3 adds dependency-aware planning and historical views. Stage 4 handles advisory revisions and withdrawals, late scans and risk acceptance.

| Stage | Source revision | What to open |
|---|---|---|
| 1 | `152e0f9d4c803085abd479602df0c4888964c262` | [Build and run](stage-1/RUN.md) |
| 2 | `6f3047e` | [Build and run](stage-2/RUN.md) |
| 3 | `381c871` | [Build and run](stage-3/RUN.md) |
| 4 | `f1893f0` | [Build and run](stage-4/RUN.md) |

On the shipped sample suites, the Stage 4 candidate scored **7/8, 9/12, 5/6 and 5/6** for suites 1–4. The isolated harness reported `claimed stage: 4`. These numbers describe the public samples, not the jury score.

See [FACTORY.md](FACTORY.md) for the team design, build handoffs, feedback loop and model usage. The stage source files match the corresponding agent revisions. For local startup, run the Docker commands from the folder for the stage you want to test; Stage 3’s RUN.md retains the earlier directory name in a comment.
