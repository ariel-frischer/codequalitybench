# Use it in your repo

**GPT-6.3 Astra:** start with eight principle names in `AGENTS.md`.
**Claude Opus 5.5:** try three principles with reasons in `CLAUDE.md`.
Choose one starting point. Add repository rules only when you have evidence
that the agent needs them.

## GPT-6.3 Astra: eight names

Names-8 had the highest design mean in v0.6. With corrected references for Rich
and WebSockets, Names-8 led Plain by 3.60 points across five tasks and
used 1.8% more coding tokens. Without WebSockets the lead was just 0.47.
In [four fresh WebSockets runs per setup](https://codequalitybench.pages.dev/studies/5#websockets-repeats),
Plain averaged 95.81 versus 83.34 for Names-8. Both passed every time.
If you already get good results with just the task, keep that as your baseline.
In v0.5, Names-8 won four of
eight follow-ups and lost four. We prefer this short reminder because the
longer rules cost more tokens without a consistent advantage.

```markdown
The task's instructions take precedence.

Follow these eight design principles:

- Single source of truth (DRY)
- Information hiding
- YAGNI
- Low coupling, high cohesion
- Readable and consistent
- Fail fast, never silently
- Composition over inheritance
- Stay changeable through tests
```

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

Five to ten lines, one sentence each, written from review comments on agent
changes in this repository. Each rule says what went wrong, what you want
instead and why. Replace the examples below with your own.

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
3. **Keep a cap.** Ten rules and about 200 words. To add an eleventh, delete
   one.
4. **Delete stale rules.** Remove a rule when the code it protected is gone,
   or when the agent has stopped making that mistake without it.
5. **Check that the file still helps.** Now and then, do one ordinary task
   with the file and once without it, and compare the reviews.

Start with just the block for your model. The feedback examples are
suggestions for your own experiments, not part of either tested prompt.
