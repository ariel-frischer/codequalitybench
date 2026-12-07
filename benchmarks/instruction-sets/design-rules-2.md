# Working instructions

1. **Store each fact once.** Before adding a field, flag or counter, check
   whether it can be computed from state that already exists; if so, compute it.
2. **A helper finishes the job.** If callers must remember a follow-up step
   after calling it, move that step inside.
3. **Keep your bookkeeping in your own object.** Do not add fields to objects
   you were handed, and do not read another class's private fields or check its
   concrete type.
4. **One implementation per rule.** If the code base already computes
   something, call it; do not write a second version.
5. **Steps that must stay consistent happen together:** under one lock, or in a
   cleanup that still completes when a callback raises.
6. **What you return to callers is opaque.** Never hand out the internal record
   itself.
7. **Add nothing that was not asked for:** no extra setters, aliases, modes or
   options.
8. **New behaviour gets tests** that check public behaviour, including the
   failure paths. Leave existing tests as they are.
