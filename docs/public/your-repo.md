# Use it in your repo

Give the agent a clear task. Use repository instructions for things it
would struggle to discover, like a compatibility promise or a required
test command. Our results suggest different starting points by model.

## GPT-6.3 Astra: start with the task alone

Skip the generic design checklist in `AGENTS.md`. Tell Astra what should
change, what must keep working and how to check the result. For example:

```markdown
Add CSV export to the reports command. Keep JSON as the default because
the nightly import depends on it. Test both formats with an empty report
and a report containing commas in field values.
```

**Why we changed our advice.** Names-8 led the original study, mostly
because of one WebSockets run. After [four more runs per setup](https://codequalitybench.pages.dev/studies/5#websockets-repeats),
Plain scored 95.72 overall across five repositories versus 95.02 for Names-8.
Both passed all five WebSockets attempts. Plain used 1.34 million coding
tokens versus 1.53 million for Names-8.

Only WebSockets was repeated. That makes Plain a reasonable baseline,
not a guaranteed winner. We tested added design advice, not whether you
should remove project-specific instructions. [Why newer models might need
less advice](https://codequalitybench.pages.dev/studies/5#less-prompting) is a hypothesis.

## Claude Opus 5.5: three principles with reasons

In v0.4, three explained principles raised the average overall score from
69.4 to 74.6 across nine runs per setup. Adding 15 rules scored 76.4,
too small a difference to distinguish from run-to-run variation here.
We never tested Names-8 on Opus. The studies used different tasks, tools
and scoring methods, so they cannot tell us which model is better or
whether one needs more explanation. See [Scoring and limitations](scoring.md).

```markdown
The task's instructions take precedence.

Three design principles follow. Each comes with its reason, so you can judge
when it applies.

Single source of truth (DRY). Keep a rule or fact in one place when its uses
must change together. Why: when the rule changes, a second copy is the one
that gets missed, and the two then disagree silently. Similar code that
serves different rules should stay separate, because merging it ties
together changes that have nothing to do with each other.

Information hiding. Keep decisions about a representation with the code that
owns it. Why: callers that know how data is stored must all be found and
edited when the storage changes, and until then they can break its
invariants. Expose the representation when callers are meant to use it
directly; a wrapper that just passes it through adds code to read and hides
nothing.

YAGNI. Solve the cases the task requires. Why: a layer built for an imagined
variant must be read, tested and kept working by everyone who touches the
code, and the variant that eventually arrives rarely has the shape that was
guessed. Add indirection when it simplifies a current case or fulfills an
explicit contract; otherwise leave that decision to the change that needs
it.
```

## Optional: feedback rules from your own reviews

If the same issue keeps coming up in review, try one short rule explaining
what to do and why. These are examples, not a checklist to paste in full.

```markdown
## Rules from our reviews

- Do not edit, skip or delete existing tests to make a change pass; add new
  tests next to them. Why: a changed test hid a regression in March.
- Database access goes through `storage/`; do not open connections in
  request handlers. Why: handlers that did leaked connections under load.
- Validate input once, at the public function, and trust it below that. Why:
  repeated checks drifted apart and disagreed.
- When two modules mirror each other (sync and async), change both in the
  same commit. Why: half-updated pairs shipped twice.
```

## Longer rules for one area

Add these only for a part of the code where the previous suggestions keep
failing, such as a migration format or a public API. Longer rule lists did
not measurably beat the short file in our runs, and every extra line is
something the agent weighs on every task. Most repositories can skip this
layer.

## Keeping feedback rules current

1. **Review each agent change.** A person can do it, or a second model with a
   fixed checklist.
2. **Wait for a repeat.** When the same complaint shows up twice, write one
   rule for it, with its reason.
3. **Keep it local.** Put a constraint that applies to one task in that
   task’s prompt rather than in every agent session.
4. **Delete stale rules.** Remove a rule when the code it protected is gone,
   or when the agent has stopped making that mistake without it.
5. **Check that the file still helps.** Repeat a few representative tasks
   with and without the proposed rule, starting from the same code.
   Compare test results, review findings and cost across runs. One lucky
   result can change the apparent winner.
