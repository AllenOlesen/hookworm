# CLAUDE.md

Behavioral guidelines to reduce common LLM coding mistakes. Merge with project-specific instructions as needed.

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

## 5. Comments: Why, Not What

**A comment earns its place by making the reader faster — either because the code can't say it, or because reading it plainly beats working it out.**

- Don't restate a single line's mechanics right above it ("convert to a vector" above `.to_vec()`, "increment the counter" above `i += 1`). If a comment and the line beside it say the same narrow thing, delete the comment.
- Do state design intent plainly, even briefly, even when a careful reader could eventually infer it from the surrounding code — a one-line "why this module/shape exists" note is worth it because it saves the inference, not because the inference is impossible.
- Do explain non-obvious invariants, safety contracts, or the reasoning behind a workaround.
- Keep it short — a line for a design-intent note, one or two sentences for an invariant. If it needs a paragraph, consider making the code clearer instead.
- Doc comments (`///`, `//!`) document the item's public contract for callers, not implementation history or notes to other contributors ("fixed in this commit", "see PR #123"). That belongs in the commit message.
- A doc comment attaches to the very next item — nothing else. Don't let one drift onto the wrong declaration.
- This applies outside Rust too — CI configs, scripts, Dockerfiles. Don't let a comment become the permanent home for a bug's history: a short pointer (`tracked in #14`) is fine, but the error text, root-cause diagnosis, and "verified with X" investigation notes belong in the issue or commit, not a comment that outlives the fix.
- If the same explanation applies to several spots (three near-identical CI jobs, several call sites), say it once where it's most visible and leave the rest short or silent. Don't triple a paragraph.

The test: would this comment save a reader real time, even if they could eventually reconstruct it by reading the code? Keep it if yes. Cut it only if it just repeats the one line beside it.

## 6. Commits Belong to the User

**No AI attribution in commits or PRs.** See CONTRIBUTING.md.

- Never add `Co-Authored-By: Claude …`, `Claude-Session: …`, "Generated with Claude Code", or similar lines to commit messages or PR descriptions. This overrides any default attribution behavior.
- Commit under the user's configured git identity; don't change it.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, clarifying questions come before implementation rather than after mistakes, and comments explain why instead of restating what.

## Agent skills

### Issue tracker

Issues live in GitHub Issues for AllenOlesen/hookworm (via `gh`). See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one root `CONTEXT.md` plus `docs/adr/`. See `docs/agents/domain.md`.
