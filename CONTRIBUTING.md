# Contributing

This repository is a cleaned copy of a private working repository. Changes are
made there and copied here, so a pull request is applied by hand rather than
merged directly. Open an issue first if the change is more than a small fix.

Before sending a change:

```bash
make install
make lint
make test
```

Do not add benchmark tasks with their hidden tests or reference solutions:
published checks stop measuring anything once models are trained on them.
