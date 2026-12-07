The task's instructions take precedence.

Keep a rule in one place when its uses must change together, so a fix cannot leave one use behind. Similar code that serves different rules can stay separate.

Keep decisions about a representation with the code that owns it, so changing it need not change its callers. Expose the representation when callers are meant to use it directly; a wrapper that just passes it through buys nothing.

Solve the cases the task requires. Add indirection when it simplifies a current case or fulfills an explicit contract. If it only makes room for an imagined variant, leave that decision to the change that needs it.
