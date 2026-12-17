"""Render one plain-text release alert from a completed batch. No mail transport."""

import argparse
from email import policy
from email.message import EmailMessage
import json
import sys


# Five platforms in both directions, plus four read-only recovery checks.
GUESTS = ("aarch64", "ppc64le", "riscv64", "s390x")
EXPECTED = tuple(
    f"{system}/{direction}"
    for system in ("mac-arm64",) + tuple("linux-" + arch for arch in GUESTS)
    for direction in ("swift-to-portable", "portable-to-swift")
) + tuple("readonly-" + arch + "/read-only-recovery" for arch in GUESTS)


def summarize(rows):
    """Count each check once. A missing row means no result, not a failed restore."""
    if not isinstance(rows, list):
        raise ValueError("Expected a list of results")
    seen = {}
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("Expected pairs of check ID and status")
        name, status = row
        if name not in EXPECTED or status not in ("passed", "mismatch"):
            raise ValueError("Unknown check or outcome")
        if seen.setdefault(name, status) != status:
            raise ValueError("Conflicting results")
    return len(EXPECTED) - len(seen), sum(v == "mismatch" for v in seen.values())


def alert(rows):
    """Return an unsent MIME message, or None on a clean batch."""
    missing, wrong = summarize(rows)
    if not (missing or wrong):
        return None

    title = {
        (True, False): "result missing",
        (False, True): "restore mismatch",
        (True, True): "mismatch and missing result",
    }[bool(missing), bool(wrong)]
    msg = EmailMessage(policy=policy.SMTP)
    msg["Subject"] = "[OpenEncrypt] " + title
    total = len(EXPECTED)
    # Keep the message independent of file names, machine names and log contents.
    lines = [
        f"Passed {total - missing - wrong} of {total} checks.",
        f"Missing results {missing}.",
        f"Restore mismatches {wrong}.",
        "",
    ]
    if wrong:
        lines.append("Hold the build and inspect the local restore comparison.")
    if missing:
        lines.append("Recover the missing test results before reviewing this build.")
    msg.set_content("\n".join(lines))
    return msg


def example(case):
    """Build a fictional batch for a local or isolated mailbox test."""
    rows = [[name, "passed"] for name in EXPECTED]
    if case in ("missing", "both"):
        rows.pop()
    if case in ("mismatch", "both"):
        rows[-1][1] = "mismatch"
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--example", choices=["clean", "missing", "mismatch", "both"])
    args = parser.parse_args()
    try:
        batch = example(args.example) if args.example else json.load(sys.stdin)
        message = alert(batch)
    except (ValueError, RecursionError):
        parser.error("Invalid release results. Check the batch format and retries.")
    if message is not None:
        sys.stdout.buffer.write(message.as_bytes())
