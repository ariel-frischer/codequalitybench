The task's instructions take precedence.

Eight design principles follow. Each has its reason, then the working rules that published authors attach to it.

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

Low coupling, high cohesion. Keep together what changes together, and keep the connections between modules few and narrow. Why: when one concern is spread over several modules, or modules lean on each other's details, every change spreads and has to be understood in several places at once.

- Put things that change for the same reason together, and separate things that change for different reasons.
- When one design decision shows up in several modules, bring it together in one place.
- Make a module's interface much simpler than its implementation. A layer that only passes calls through adds a connection without hiding anything.
- Treat each new dependency between modules as a decision: it is easier to add than to remove.
- Keep dependencies between large modules pointing one way and avoid cycles. To break an unwanted dependency, define the interface in the module that needs it and implement it elsewhere.

Readable and consistent. Write code the next reader understands without asking, in the style of the code around it. Why: every later change starts with reading, and a surprising pattern, a misleading name or a missing reason costs each reader time and invites a wrong edit.

- Match the style of the module you are editing; consistency within one module matters most, then within the project. Where no written rule applies, follow the existing code.
- Do not mix a large style change into a change of behaviour.
- Comment why code exists, not what it does. If what it does needs explaining, simplify the code.
- When a fragment takes effort to understand, extract it and name the function after what it does.
- Use comments for what a signature cannot say: behaviour, side effects, constraints on use.

Fail fast, never silently. Detect a wrong state where it enters and stop with a clear error, and prefer data that cannot hold an invalid state. Why: an error that is swallowed or replaced by a default surfaces later, far from its cause, where it is expensive to find; a state the types cannot express needs no check.

- When something required is missing or wrong, fail immediately and visibly instead of continuing with a default. Where an operation can be defined so that the error cannot occur, prefer that.
- Put the values needed to diagnose the problem into the error message, not only the condition that failed.
- Catch errors broadly only in one top-level handler that reports them. Elsewhere keep each error-handling block small and handle specific errors.
- Check at the seams where other code or outside input reaches you, not inside your own logic. Parse input into a precise type at the boundary, before acting on any of it.
- Choose data structures that cannot hold invalid combinations. Not every invariant is worth encoding in types; document the ones that are not.

Composition over inheritance. Reuse behaviour by holding and calling other objects, and subclass only where the child can stand in for the parent. Why: a subclass depends on its parent's internals, so a change in the parent can break it, and a method left open to overriding is a promise that is hard to take back.

- Reach for composition first: build larger objects by plugging smaller ones together. Do not subclass only to share code.
- Subclass only when the child works everywhere the parent is expected.
- Making a method overridable is a stronger promise than making it callable. If a class is meant to be extended, document which parts are safe to override; otherwise discourage or prevent it.
- Keep interfaces small.
- Inheritance is fine for a true is-a specialization and for implementing an interface. The target is inheriting implementation to reuse code.

Stay changeable through tests. Keep the code safe to change: tests that pin behaviour, and refactoring in small steps. Why: without tests that check behaviour, every refactoring is a gamble and the code stops being improved; tests tied to structure block the refactorings they should make safe.

- Test through the public interface, the way callers use it. Write a test for each behaviour, not for each method.
- A test should fail when behaviour changes and not when only the structure changes.
- Use real objects where practical, and a test double where the real one is awkward.
- Refactor first so that the change becomes easy, then make the change. Refactor only while the tests pass.
- Leave code a little better than you found it, but keep a sizeable refactoring in a separate change from features and fixes.
