# Post-PASS Learning Loop (Edit-Source §6.3)

Run this checklist **ONLY AFTER** `nemesis verify-fix` exits `0` (`pass` on line 1 of `check.md`). Never write speculative lessons from an unverified theory or an `Inconclusive` (`exit 3`) run.

## Gate: Should Anything Be Recorded?

Ask two questions:
1. **Did this bug reveal a reusable crash-consistency, kernel, filesystem, or external-mock failure pattern** not already captured in `_shared/patterns/`?
2. **Is the lesson repo-agnostic** (applies across codebases, not a one-off function name in one repo)?

If **NO** to either -> stop. Do not touch any skill files.

## Where to Edit (Never Bloat L0)

- **Target repo:** NEVER write notes, journals, or ICM files into the target repository. Target repos keep only `nemesis.toml`, `.nemesis/scripts/*`, and `.github/workflows/nemesis-gate.yml`.
- **Existing pattern card (`_shared/patterns/<card>.md`):** Append at most 3–5 concrete lines (symptom signature, kernel/FS interaction, or fix pitfall) while keeping the card strictly `<800` tokens.
- **New pattern card:** Only if no existing card fits. Create `_shared/patterns/<slug>.md` (`<800` tokens, sections: *Signature*, *Root Mechanism*, *How Nemesis Catches It*, *Root-Cause Fix*, *False-Fix Trap*) and add a single row to `_shared/patterns/INDEX.md`.
- **Reusable mock template:** Only if a new generic protocol family emerged, add a declarative TOML example under `_shared/mocks/<name>.toml` (zero secrets, zero hardcoded app logic).
- **`SKILL.md`:** NEVER append bug anecdotes to `SKILL.md` (must remain `<= 60` lines / `<600` tokens).
