# Working instructions

- Read the code around your change before editing it, and follow the patterns,
  names and error handling already used there.
- Expect this code to be extended later by someone who has not seen this
  request. Put each responsibility in one place, with a clear name, so a
  related requirement can be added without rewriting what you wrote.
- Prefer one shared code path over copies of similar logic. If you find
  yourself duplicating a block, extract it.
- Keep state changes and their cleanup together, and make failure paths leave
  the data as it was before the operation started.
- Keep existing public behaviour and existing tests working.
- Run the project's tests for the code you changed before you finish.
