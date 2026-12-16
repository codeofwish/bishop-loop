# Contributing

Issues and pull requests are welcome.

- Keep `skills/bishop-loop/` and `.agents/skills/bishop-loop/` identical; CI checks it.
- `runlog.py` stays standard-library only, so it runs anywhere Python 3.8+ does.
- Any change to hashing, signing or verification needs a test in `tests/test_runlog.py`. Run `python3 tests/test_runlog.py` before you open a PR.
- Security problems: see SECURITY.md, do not open a public issue.
