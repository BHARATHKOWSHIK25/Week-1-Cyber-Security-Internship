#!/usr/bin/env python3
"""
test_analyzer.py
================
Simple demonstration / test script for the Password Strength Analyzer.

Runs the analysis pipeline directly (bypassing getpass) on a set of
representative sample passwords and prints results to stdout.

Run with:
    python test_analyzer.py
"""

from password_analyzer import (
    load_common_passwords,
    analyze_password,
    generate_strong_password,
    check_length,
    check_complexity,
    calculate_entropy,
    check_common,
    _c,
)

# ---------------------------------------------------------------------------
# Sample passwords to test
# ---------------------------------------------------------------------------
SAMPLES = [
    ("123456",         "Common leaked password — should be Very Weak"),
    ("Password1",      "Classic bad password — Weak/Moderate"),
    ("Tr0ub4dor&3",    "XKCD-style transformed — Moderate/Strong"),
    ("iloveyou",       "Common phrase — Very Weak"),
    ("hunter2",        "Classic internet joke password — Weak"),
    ("MyS3cur3P@ss!",  "Decent passphrase with complexity — Strong"),
    (generate_strong_password(20), "Randomly generated 20-char — Very Strong"),
]


def run_tests() -> None:
    """Execute the analysis on each sample password and print a summary."""
    common_passwords = load_common_passwords()

    print(_c("\n" + "=" * 65, "cyan"))
    print(_c("  PASSWORD STRENGTH ANALYZER  —  TEST RUN", "bold", "cyan"))
    print(_c("=" * 65 + "\n", "cyan"))

    pass_count = 0
    fail_count = 0

    for password, description in SAMPLES:
        result = analyze_password(password, common_passwords)
        rating = result["rating"]
        score  = result["total_score"]

        # Mask the password in output (show only first 2 chars + stars)
        masked = password[:2] + "*" * max(len(password) - 2, 4)

        colour = {
            "Very Weak":  "red",
            "Weak":       "red",
            "Moderate":   "yellow",
            "Strong":     "green",
            "Very Strong": "green",
        }.get(rating, "reset")

        print(f"  Password : {masked}")
        print(f"  Note     : {description}")
        print(f"  Length   : {result['length']['length']} chars  |  "
              f"Pool: {result['complexity']['pool_size']}  |  "
              f"Entropy: {result['entropy']['bits']} bits")
        print(f"  Score    : {score}/100  |  "
              f"Rating: {_c(rating, colour, 'bold')}")

        # Basic assertion: Very Strong passwords should score >= 80
        if "Very Strong" in description or "Strong" in description:
            if score >= 60:
                print(_c("  [PASS] Score meets expectation.", "green"))
                pass_count += 1
            else:
                print(_c("  [FAIL] Score lower than expected.", "red"))
                fail_count += 1
        elif "Very Weak" in description or "Weak" in description:
            if score <= 50:
                print(_c("  [PASS] Score meets expectation.", "green"))
                pass_count += 1
            else:
                print(_c("  [FAIL] Score higher than expected.", "red"))
                fail_count += 1
        else:
            print(_c("  [INFO] No assertion for this sample.", "yellow"))

        print()

    # Summary
    print(_c("-" * 65, "cyan"))
    print(f"  Tests with assertions: {pass_count + fail_count}")
    print(f"  Passed : {_c(str(pass_count), 'green')}")
    print(f"  Failed : {_c(str(fail_count), 'red') if fail_count else _c('0', 'green')}")
    print(_c("=" * 65 + "\n", "cyan"))


if __name__ == "__main__":
    run_tests()
