# Contributing to OpenSOC Africa

Thank you for helping build an accessible defensive-security toolkit.

## Ways to contribute
- Add parsers for documented log formats.
- Propose a detection rule with benign and malicious-looking synthetic examples.
- Improve tests, documentation, accessibility or translations.
- Report reproducible bugs and usability issues.

## Pull request checklist
1. Open an issue for substantial changes.
2. Keep changes focused and backward-compatible where possible.
3. Add tests for new behavior and regression cases.
4. Use synthetic or sanitized data only.
5. Explain false-positive risks and limitations for detection rules.
6. Run `python -m unittest discover -s tests -v`.
7. Never include secrets, personal data, customer logs or live credentials.

By contributing, you agree that your contributions are provided under the repository's MIT license. Be respectful and follow CODE_OF_CONDUCT.md.
