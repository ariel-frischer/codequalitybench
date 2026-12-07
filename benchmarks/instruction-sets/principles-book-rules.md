The task's instructions take precedence.

Three design principles follow. Each has its reason, then the working rules that published authors attach to it.

Single source of truth (DRY). Every piece of knowledge has one authoritative place in the code. Why: when that knowledge changes, a second copy is the one that gets missed, and the two then disagree silently.

- The test is change, not appearance. If one change in the requirements would force the same edit in several places, that knowledge is duplicated: bring it to one place.
- Code that looks alike but answers to different requirements is not duplication. Leave it separate.
- With two similar cases, tolerate the repetition. Extract at the third, when the shared shape is known.
- If shared code needs a flag or another conditional branch for each new caller, it is the wrong abstraction. Prefer the duplication: put the code back in its callers and keep in each only what it uses.
- Do not remove repetition with a construction that makes the cases harder to change one at a time.

Information hiding. Each decision that is hard or likely to change belongs to one module that hides it. Why: callers that know how data is stored must all be found and edited when the storage changes, and until then they can break its invariants.

- Split code by the decisions it hides (a format, a layout, an algorithm), not by the order in which steps run.
- Keep a data structure in one module with the procedures that read and modify it. Do not make its layout the interface between modules.
- Make every class and member as inaccessible as it can be: private unless something outside needs it.
- Do not hand out a mutable internal collection. Return a copy or a read-only view.
- Tell an object what to do instead of pulling its data out and acting on it, and do not reach through one object to another. Plain query methods are fine where an object really is a container of data.

YAGNI. Build what is needed now. Why: a capability built for a presumed need costs effort to build, delays what is needed, and makes every later change harder; often the presumed need never arrives, or arrives in a different shape.

- Do not build a capability for a requirement that is not in use now.
- A parameter, field, method or abstraction that nothing uses yet is presumed guilty. Add it when you are ready to use it.
- Before adding flexibility, imagine making that change later. If it would not cost much more then, leave it out now. A step that costs almost nothing and adds no complexity is fine.
- Remove unused classes, methods, fields and parameters, and collapse a hierarchy or a layer of delegation that serves one case. Code whose job is to be a framework for others is the exception.
- This is about features, not care. Still refactor, test, and keep the code easy to change. Give a new module an interface general enough to be simple, and implement only what today needs.
