# Tollbooth

Checks a `requirements.txt` for unpinned packages and known vulnerabilities, using the
free [OSV](https://osv.dev) database. Python standard library only. Needs internet.

    python tollbooth.py sample-requirements.txt --output report.json

Exit codes: `0` all checked and clean, `1` vulnerabilities found, `2` incomplete check.

## Limits
- Checks only the packages listed, not their dependencies (run it on `pip freeze` output to include them).
- Does not follow `-r` includes or check links.
- "OK" means no known issues in OSV, not that a package is safe.
- `sample-requirements.txt` lists old versions on purpose. Do not install it.

Built with AI assistance.
