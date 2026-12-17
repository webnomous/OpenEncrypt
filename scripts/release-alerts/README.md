# OpenEncrypt release alerts

Thirteen passing checks can mean two different things. A runner might have
failed to report a result, or a restored file might differ from the original.
Recover a missing result. For a mismatch, hold the build and inspect the
comparison locally. If both happen, one message carries both instructions.

This optional maintainer tool runs separately from OpenEncrypt. It reads a
completed report and writes an unsent plain-text message to standard output.
It never connects to a network. Neither app imports the tool, collects reports
or emails users.

## Try the examples

Use Python 3.9 or later with the standard library, from the repository root.

```sh
cd scripts/release-alerts
python3 -B alerts.py --example clean     # no output
python3 -B alerts.py --example missing
python3 -B alerts.py --example mismatch
python3 -B alerts.py --example both
python3 -B test_alerts.py -v
```

The examples simulate results. The tests parse each generated email and
check all 120 combinations of totals, including the silent all-pass case.
They also check duplicate rows, invalid reports and a sample inbox response.

## Use a completed batch

Run `python3 -B alerts.py < results.json` once per completed batch. The input
is a JSON array of pairs. For example, these two rows leave 12 checks missing.

```json
[
  ["mac-arm64/swift-to-portable", "passed"],
  ["linux-riscv64/portable-to-swift", "mismatch"]
]
```

The 14 check IDs in [alerts.py](alerts.py) cover both directions on macOS
Arm64 and four Linux targets, plus four read-only recovery checks. Omit any
check without a result. An identical retry counts once. Unknown IDs, other
outcomes and conflicting retries fail with a nonzero exit. Check the exit
status before interpreting empty output as success. A runner that never
finishes needs separate monitoring.

Input comes from the maintainer's test harness. Keep file paths, logs, user
data and credentials out of the report. Output contains only fixed wording
and counts. A separate mail system supplies sender and recipient.

## Check delivery with testmail.app

1. Generate the synthetic two-issue example above. Send its subject and
   plain-text body without a signature to a fresh tag in your own test
   namespace. Never forward real user data.
2. Retrieve that tag alone with the [testmail.app JSON API](https://testmail.app/docs/).
   Keep any API key in a secret store. Never commit keys or inbox responses.
3. Pipe the JSON response into `python3 -B check_inbox.py`. The checker
   requires exactly one matching subject and body, allowing whitespace
   changes made by the mail client. It prints no inbox contents.

The local test suite uses synthetic messages. A passing local test alone
does not establish that the mail service delivered an email.
