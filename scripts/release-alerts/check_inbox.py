"""Check one tag-filtered testmail.app JSON result locally. Never print inbox data."""

import json
import sys

from alerts import alert, example


def matches(response):
    """Accept exactly one delivered copy of the synthetic two-issue notice."""
    if not isinstance(response, dict) or response.get("result") != "success":
        return False
    messages = response.get("emails")
    if response.get("count") != 1 or not isinstance(messages, list) or len(messages) != 1:
        return False
    received = messages[0]
    expected = alert(example("both"))
    if not isinstance(received, dict) or received.get("subject") != expected["Subject"]:
        return False
    text = received.get("text")
    # A mail client may wrap lines or convert CRLF to LF during delivery.
    return isinstance(text, str) and text.split() == expected.get_content().split()


if __name__ == "__main__":
    try:
        ok = matches(json.load(sys.stdin))
    except (ValueError, RecursionError):
        ok = False
    if not ok:
        sys.exit("Expected one matching release test email. Check the tag and delivery.")
    print("Release email subject and body match.")
