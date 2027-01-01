# Contributing

1. Fork the repository and create a focused branch.
2. Keep provider integrations limited to documented, permitted APIs.
3. Add tests for new parsing, scoring, and provider-status behavior.
4. Do not add credential harvesting, access-control bypass, stealth, or destructive scanning.
5. Run `python -m unittest discover -s tests -v` before opening a pull request.
6. Update the README and `docs/SOURCES.md` when adding a provider.
