The task's instructions take precedence.

Three design principles follow. Each comes with its reason, so you can judge when it applies.

Single source of truth (DRY). Keep a rule or fact in one place when its uses must change together. Why: when the rule changes, a second copy is the one that gets missed, and the two then disagree silently. Similar code that serves different rules should stay separate, because merging it ties together changes that have nothing to do with each other.

Information hiding. Keep decisions about a representation with the code that owns it. Why: callers that know how data is stored must all be found and edited when the storage changes, and until then they can break its invariants. Expose the representation when callers are meant to use it directly; a wrapper that just passes it through adds code to read and hides nothing.

YAGNI. Solve the cases the task requires. Why: a layer built for an imagined variant must be read, tested and kept working by everyone who touches the code, and the variant that eventually arrives rarely has the shape that was guessed. Add indirection when it simplifies a current case or fulfills an explicit contract; otherwise leave that decision to the change that needs it.
