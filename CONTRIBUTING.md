# Contributing

## Ground rules

These are the project's guarantees, so changes that break them won't be merged:

- **No networking**, ever: no update checks, telemetry, crash upload or "phone home".
- **Mac dependencies.** The Mac app uses Apple system frameworks only. The portable preview uses the Python dependencies documented in [portable/README.md](portable/README.md).
- **No persistent state.** No `UserDefaults` writes, files in `~/Library`, logs or analytics.
- **No identifying data** in encrypted files or the built app.
- **Format changes** need a new format version, an update to `docs/DESIGN.md`, and continued
  support for decrypting older versions.

## Workflow

```sh
./scripts/test.sh    # all unit tests must pass
sh scripts/build.sh   # release build + identity check
./scripts/audit.sh   # all checks must pass
```

To test changes to the portable preview, follow the developer instructions in [portable/README.md](portable/README.md).

New cryptographic code needs published test vectors. Bug fixes need a test that fails without
the fix.

## Contributing anonymously

Git records more about you than the code does. Before your first commit:

```sh
git config user.name  "your-pseudonym"
git config user.email "your-pseudonym@users.noreply.example"   # or your code host's no-reply address
export TZ=UTC                                                  # commit dates include your time-zone offset
```

- Run `git log --format='%an <%ae> %ad'` before pushing to check what you're publishing.
- Your code host sees the IP address you push from.
- Push with git rather than uploading a zip. Git doesn't carry macOS extended attributes,
  `.DS_Store` files or folder names above the repository.
