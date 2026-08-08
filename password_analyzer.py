#!/usr/bin/env python3
"""
Password Strength Analyzer
===========================
A command-line tool for cybersecurity education (Week 1 Internship Assignment).

Demonstrates core concepts:
  - Password entropy calculation
  - Complexity analysis
  - Common-password detection
  - Salted hashing (PBKDF2-HMAC-SHA256) for password history
  - Cryptographically secure password generation (secrets module)

Usage:
    python password_analyzer.py                        # Interactive analysis
    python password_analyzer.py --username alice       # With reuse checking
    python password_analyzer.py --generate             # Generate a strong password
    python password_analyzer.py --generate --length 20 # Custom length
"""

import argparse
import getpass
import hashlib
import math
import re
import secrets
import sqlite3
import string
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

# Path to the bundled common-passwords wordlist (same directory as this script)
COMMON_PASSWORDS_FILE: Path = Path(__file__).parent / "common_passwords.txt"

# SQLite database stored in the same directory; excluded via .gitignore
DB_FILE: Path = Path(__file__).parent / "password_history.db"

# PBKDF2 iteration count - higher = slower brute-force; NIST recommends >=600k
PBKDF2_ITERATIONS: int = 600_000

# Default generated-password length
DEFAULT_GEN_LENGTH: int = 16

# Strength thresholds (weighted score out of 100)
STRENGTH_THRESHOLDS: dict = {
    "Very Weak":  20,
    "Weak":       40,
    "Moderate":   60,
    "Strong":     80,
    "Very Strong": 101,   # sentinel; anything above 80 qualifies
}

# Colour codes (ANSI) for terminal output
COLOUR = {
    "red":    "\033[91m",
    "yellow": "\033[93m",
    "cyan":   "\033[96m",
    "green":  "\033[92m",
    "bold":   "\033[1m",
    "reset":  "\033[0m",
}

RATING_COLOUR: dict = {
    "Very Weak":   "red",
    "Weak":        "red",
    "Moderate":    "yellow",
    "Strong":      "green",
    "Very Strong": "green",
}


# ---------------------------------------------------------------------------
# Helper: ANSI colour wrapper
# ---------------------------------------------------------------------------

def _c(text: str, *styles: str) -> str:
    """Wrap *text* with ANSI colour/style codes.

    Parameters
    ----------
    text : str
        The string to colour.
    *styles : str
        One or more keys from the COLOUR dict.

    Returns
    -------
    str
        ANSI-escaped string (falls back to plain text on non-TTY).
    """
    if not sys.stdout.isatty():
        return text
    prefix = "".join(COLOUR[s] for s in styles if s in COLOUR)
    return f"{prefix}{text}{COLOUR['reset']}"


# ===========================================================================
# 1. COMMON PASSWORD LOADING
# ===========================================================================

def load_common_passwords(filepath: Path = COMMON_PASSWORDS_FILE) -> set:
    """Load the bundled list of common/leaked passwords into a set.

    Parameters
    ----------
    filepath : Path
        Path to the plain-text wordlist (one password per line).

    Returns
    -------
    set
        Lowercase password strings for case-insensitive comparison.
    """
    if not filepath.exists():
        print(_c(f"[WARN] Common-password list not found at {filepath}.", "yellow"))
        return set()
    with filepath.open("r", encoding="utf-8", errors="ignore") as fh:
        return {line.strip().lower() for line in fh if line.strip()}


# ===========================================================================
# 2. PASSWORD ANALYSIS FUNCTIONS
# ===========================================================================

def check_length(password: str) -> dict:
    """Evaluate password length and return a score and feedback.

    Parameters
    ----------
    password : str
        The password to evaluate.

    Returns
    -------
    dict
        Keys: ``length`` (int), ``score`` (0-25), ``feedback`` (str).
    """
    n = len(password)
    if n < 8:
        score, fb = 0, "Very short - under 8 characters (critical risk)."
    elif n < 12:
        score, fb = 10, "Short - 8-11 characters (below recommended minimum)."
    elif n < 16:
        score, fb = 18, "Acceptable length (12-15 characters)."
    elif n < 20:
        score, fb = 22, "Good length (16-19 characters)."
    else:
        score, fb = 25, "Excellent length (20+ characters)."
    return {"length": n, "score": score, "feedback": fb}


def check_complexity(password: str) -> dict:
    """Assess character-class diversity and return subscores and flags.

    Parameters
    ----------
    password : str
        The password to evaluate.

    Returns
    -------
    dict
        Keys: ``has_upper``, ``has_lower``, ``has_digit``, ``has_special``
        (all bool), ``pool_size`` (int), ``score`` (0-30), ``feedback`` (list).
    """
    has_upper   = bool(re.search(r"[A-Z]", password))
    has_lower   = bool(re.search(r"[a-z]", password))
    has_digit   = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))

    # Character pool size drives entropy calculation
    pool = 0
    if has_upper:   pool += 26
    if has_lower:   pool += 26
    if has_digit:   pool += 10
    if has_special: pool += 32   # printable non-alphanumeric chars approx 32

    classes_met = sum([has_upper, has_lower, has_digit, has_special])
    score = min(classes_met * 7, 30)

    feedback = []
    if not has_upper:   feedback.append("Add uppercase letters (A-Z).")
    if not has_lower:   feedback.append("Add lowercase letters (a-z).")
    if not has_digit:   feedback.append("Add digits (0-9).")
    if not has_special: feedback.append("Add special characters (!@#$...).")

    return {
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "pool_size": pool,
        "score": score,
        "feedback": feedback,
    }


def calculate_entropy(password: str, pool_size: int) -> dict:
    """Calculate Shannon-like password entropy in bits.

    Formula: Entropy = length x log2(pool_size)

    A pool_size of 0 is treated as 1 to avoid math domain errors.

    Parameters
    ----------
    password : str
        The password (used for its length).
    pool_size : int
        Number of distinct characters in the character set used.

    Returns
    -------
    dict
        Keys: ``bits`` (float), ``score`` (0-25), ``feedback`` (str).
    """
    n = len(password)
    safe_pool = max(pool_size, 1)
    bits = n * math.log2(safe_pool)

    if bits < 28:
        score, fb = 0,  "Extremely low entropy - trivially crackable."
    elif bits < 36:
        score, fb = 5,  "Very low entropy."
    elif bits < 50:
        score, fb = 10, "Low entropy - vulnerable to brute-force."
    elif bits < 60:
        score, fb = 15, "Moderate entropy."
    elif bits < 80:
        score, fb = 20, "Good entropy."
    else:
        score, fb = 25, "Excellent entropy - computationally infeasible to brute-force."

    return {"bits": round(bits, 2), "score": score, "feedback": fb}


def check_common(password: str, common_passwords: set) -> dict:
    """Check whether the password appears in the common-password list.

    Comparison is case-insensitive.

    Parameters
    ----------
    password : str
        The candidate password.
    common_passwords : set
        Pre-loaded set of lowercased common passwords.

    Returns
    -------
    dict
        Keys: ``is_common`` (bool), ``score`` (0 or 20), ``feedback`` (str).
    """
    is_common = password.lower() in common_passwords
    if is_common:
        return {
            "is_common": True,
            "score": 0,
            "feedback": "CRITICAL: Password found in leaked/common password lists!",
        }
    return {
        "is_common": False,
        "score": 20,
        "feedback": "Not found in common-password list. OK",
    }


def compute_overall_rating(total_score: int) -> str:
    """Map a numeric total score to a human-readable strength label.

    Parameters
    ----------
    total_score : int
        Weighted score (0-100).

    Returns
    -------
    str
        One of: Very Weak, Weak, Moderate, Strong, Very Strong.
    """
    for label, threshold in STRENGTH_THRESHOLDS.items():
        if total_score < threshold:
            return label
    return "Very Strong"


def analyze_password(password: str, common_passwords: set) -> dict:
    """Run the full analysis pipeline on a single password.

    Parameters
    ----------
    password : str
        The password to analyse. Never stored or logged externally.
    common_passwords : set
        Pre-loaded common-password set.

    Returns
    -------
    dict
        Comprehensive analysis result including sub-scores, entropy, and
        an overall strength rating.
    """
    length_result     = check_length(password)
    complexity_result = check_complexity(password)
    entropy_result    = calculate_entropy(password, complexity_result["pool_size"])
    common_result     = check_common(password, common_passwords)

    total_score = (
        length_result["score"]
        + complexity_result["score"]
        + entropy_result["score"]
        + common_result["score"]
    )
    total_score = min(total_score, 100)

    # Force Very Weak if the password is in the common list
    if common_result["is_common"]:
        total_score = min(total_score, 15)

    rating = compute_overall_rating(total_score)

    return {
        "length":      length_result,
        "complexity":  complexity_result,
        "entropy":     entropy_result,
        "common":      common_result,
        "total_score": total_score,
        "rating":      rating,
    }


# ===========================================================================
# 3. PASSWORD GENERATION & SUGGESTIONS
# ===========================================================================

def generate_strong_password(length: int = DEFAULT_GEN_LENGTH) -> str:
    """Generate a cryptographically secure random password.

    Uses secrets.choice (CSPRNG) - never the random module.
    Guarantees at least one character from each character class.

    Parameters
    ----------
    length : int
        Desired password length (minimum 12 enforced).

    Returns
    -------
    str
        A random, strong password string.
    """
    length = max(length, 12)
    alphabet = string.ascii_letters + string.digits + string.punctuation

    # Ensure at least one character from each required class
    mandatory = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - 4)]
    pool = mandatory + remaining

    # Shuffle using Fisher-Yates via secrets to avoid positional bias
    for i in range(len(pool) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pool[i], pool[j] = pool[j], pool[i]

    return "".join(pool)


def mutate_password(password: str) -> str:
    """Strengthen a password through leet-speak substitutions and random suffix.

    Parameters
    ----------
    password : str
        The original (potentially weak) password.

    Returns
    -------
    str
        A mutated, stronger variant. Does not store the original.
    """
    substitutions = {
        "a": "@", "A": "@",
        "e": "3", "E": "3",
        "i": "1", "I": "1",
        "o": "0", "O": "0",
        "s": "$", "S": "$",
        "t": "7", "T": "7",
    }
    mutated = "".join(substitutions.get(ch, ch) for ch in password)

    # Append a random 2-digit number and a random symbol for extra entropy
    suffix_digits = "".join(secrets.choice(string.digits) for _ in range(2))
    suffix_symbol = secrets.choice("!@#$%^&*")
    mutated += suffix_digits + suffix_symbol

    # Pad to at least 14 characters if still short
    while len(mutated) < 14:
        mutated += secrets.choice(string.ascii_letters + string.digits)

    return mutated


def suggest_alternatives(password: str) -> list:
    """Produce three password suggestions inspired by the original.

    Parameters
    ----------
    password : str
        The user's original password. Used only locally; never stored.

    Returns
    -------
    list
        Three suggestion strings: one mutation, two fully random passwords.
    """
    return [
        mutate_password(password),
        generate_strong_password(16),
        generate_strong_password(20),
    ]


# ===========================================================================
# 4. DISPLAY / REPORTING
# ===========================================================================

def print_banner() -> None:
    """Print the tool ASCII banner to stdout."""
    banner = r"""
  ____                               _
 |  _ \ __ _ ___ _____      _____  | |_ __
 | |_) / _` / __/ __\ \ /\ / / _ \ | | '_ \
 |  __/ (_| \__ \__ \\ V  V / (_) || | | | |
 |_|   \__,_|___/___/ \_/\_/ \___/ |_|_| |_|

  ____  _                            _   _
 / ___|| |_ _ __ ___ _ __   __ _| |_| |__
 \___ \| __| '__/ _ \ '_ \ / _` | __| '_ \
  ___) | |_| | |  __/ | | | (_| | |_| | | |
 |____/ \__|_|  \___|_| |_|\__, |\__|_| |_|
                             |___/
       A n a l y z e r                  v1.0
"""
    print(_c(banner, "cyan", "bold"))


def print_analysis_report(result: dict, username: Optional[str] = None) -> None:
    """Pretty-print the full analysis report to stdout.

    Parameters
    ----------
    result : dict
        Output of analyze_password().
    username : str, optional
        If provided, displayed in the report header.
    """
    sep = "-" * 60
    print()
    print(_c(sep, "cyan"))
    print(_c("  PASSWORD ANALYSIS REPORT", "bold", "cyan"))
    if username:
        print(_c(f"  User: {username}", "cyan"))
    print(_c(sep, "cyan"))

    # Length section
    ln = result["length"]
    print(f"\n  LENGTH              : {ln['length']} characters")
    print(f"  Score               : {ln['score']}/25")
    print(f"  Feedback            : {ln['feedback']}")

    # Complexity section
    cx = result["complexity"]
    checks = {
        "Uppercase (A-Z)": cx["has_upper"],
        "Lowercase (a-z)": cx["has_lower"],
        "Digits (0-9)":    cx["has_digit"],
        "Special chars":   cx["has_special"],
    }
    print(f"\n  COMPLEXITY")
    for label, present in checks.items():
        tick = _c("[OK]", "green") if present else _c("[X]", "red")
        print(f"    {label:<20} {tick}")
    print(f"  Character pool size : {cx['pool_size']}")
    print(f"  Score               : {cx['score']}/30")
    if cx["feedback"]:
        for tip in cx["feedback"]:
            print(f"    {_c('!', 'yellow')} {tip}")

    # Entropy section
    en = result["entropy"]
    ln_val = result["length"]["length"]
    pool   = result["complexity"]["pool_size"]
    print(f"\n  ENTROPY             : {en['bits']} bits")
    print(f"  Score               : {en['score']}/25")
    print(f"  Assessment          : {en['feedback']}")
    print(f"  Formula             : {ln_val} x log2({pool}) = {en['bits']} bits")

    # Common password check
    cm = result["common"]
    print(f"\n  COMMON PASSWORD CHECK")
    cm_text = _c(cm["feedback"], "red") if cm["is_common"] else _c(cm["feedback"], "green")
    print(f"  {cm_text}")
    print(f"  Score               : {cm['score']}/20")

    # Overall rating
    rating   = result["rating"]
    r_colour = RATING_COLOUR.get(rating, "reset")
    score    = result["total_score"]
    bar_len  = int(score / 2)
    bar      = "#" * bar_len + "." * (50 - bar_len)

    print(f"\n  OVERALL SCORE       : {score}/100")
    print(f"  [{_c(bar, r_colour)}]")
    print(f"  Strength Rating     : {_c(rating, r_colour, 'bold')}")
    print()
    print(_c(sep, "cyan"))


def print_suggestions(suggestions: list) -> None:
    """Print password suggestion alternatives.

    The source password is NOT echoed back.

    Parameters
    ----------
    suggestions : list
        List of suggested passwords from suggest_alternatives().
    """
    print(_c("\n  SUGGESTED STRONGER ALTERNATIVES", "bold", "cyan"))
    labels = [
        "1. Mutated variant  ",
        "2. Random (16-char) ",
        "3. Random (20-char) ",
    ]
    for label, pwd in zip(labels, suggestions):
        print(f"  {label}: {_c(pwd, 'green')}")
    print()


# ===========================================================================
# 5. SQLITE PASSWORD HISTORY  (optional --username feature)
# ===========================================================================

def _get_connection() -> sqlite3.Connection:
    """Open (or create) the SQLite database and initialise the schema.

    The database stores SALTED HASHES - never plaintext passwords.

    Returns
    -------
    sqlite3.Connection
        A ready-to-use database connection.
    """
    conn = sqlite3.connect(str(DB_FILE))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            username  TEXT    NOT NULL,
            salt      BLOB    NOT NULL,
            hash      BLOB    NOT NULL,
            created   TEXT    NOT NULL
        )
    """)
    conn.commit()
    return conn


def _hash_password(password: str, salt: bytes) -> bytes:
    """Derive a secure hash using PBKDF2-HMAC-SHA256.

    This is a one-way, salted derivation; the plaintext is never stored.

    Parameters
    ----------
    password : str
        The plaintext password to hash.
    salt : bytes
        A random per-entry salt (16 bytes recommended).

    Returns
    -------
    bytes
        The derived key (32 bytes).
    """
    return hashlib.pbkdf2_hmac(
        hash_name="sha256",
        password=password.encode("utf-8"),
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        dklen=32,
    )


def check_password_reuse(username: str, password: str) -> bool:
    """Return True if password matches any entry in the username history.

    Each stored entry has its own unique salt, so each must be tested
    independently to verify a match.

    Parameters
    ----------
    username : str
        The user whose history to search.
    password : str
        The candidate password (plaintext, used only transiently in memory).

    Returns
    -------
    bool
        True if this password was previously used, False otherwise.
    """
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT salt, hash FROM password_history WHERE username = ?",
            (username,),
        ).fetchall()

    for salt_blob, stored_hash in rows:
        candidate_hash = _hash_password(password, salt_blob)
        # Timing-safe comparison using hashlib.compare_digest
        if hashlib.compare_digest(candidate_hash, stored_hash):
            return True
    return False


def add_password_to_history(username: str, password: str) -> None:
    """Hash the password with a fresh random salt and store in the database.

    The plaintext password is NEVER written to disk.

    Parameters
    ----------
    username : str
        The user to associate this record with.
    password : str
        The accepted password (plaintext; hashed and discarded immediately).
    """
    salt    = secrets.token_bytes(16)      # 128-bit cryptographically random salt
    pw_hash = _hash_password(password, salt)
    created = datetime.utcnow().isoformat()

    with _get_connection() as conn:
        conn.execute(
            "INSERT INTO password_history (username, salt, hash, created) VALUES (?, ?, ?, ?)",
            (username, salt, pw_hash, created),
        )
        conn.commit()


# ===========================================================================
# 6. CLI ENTRY POINT
# ===========================================================================

def build_arg_parser() -> argparse.ArgumentParser:
    """Construct and return the CLI argument parser.

    Returns
    -------
    argparse.ArgumentParser
        Configured parser with all supported flags.
    """
    parser = argparse.ArgumentParser(
        prog="password_analyzer",
        description="Password Strength Analyzer - Cybersecurity Internship Week 1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python password_analyzer.py
  python password_analyzer.py --username alice
  python password_analyzer.py --generate
  python password_analyzer.py --generate --length 24
""",
    )
    parser.add_argument(
        "--username", "-u",
        metavar="NAME",
        help="Enable password-reuse checking against local SQLite history for this user.",
    )
    parser.add_argument(
        "--generate", "-g",
        action="store_true",
        help="Generate and print a strong random password, then exit.",
    )
    parser.add_argument(
        "--length", "-l",
        type=int,
        default=DEFAULT_GEN_LENGTH,
        metavar="N",
        help=f"Length for --generate mode (default: {DEFAULT_GEN_LENGTH}, minimum: 12).",
    )
    return parser


def interactive_mode(common_passwords: set, username: Optional[str]) -> None:
    """Run the interactive password-analysis flow.

    Password input is collected via getpass.getpass so it is NOT echoed
    to the terminal.

    Parameters
    ----------
    common_passwords : set
        Pre-loaded common-password set.
    username : str or None
        If provided, password-reuse checking is enabled.
    """
    print(_c("\n  Enter the password to analyse (input hidden):", "bold"))
    try:
        password = getpass.getpass("  Password: ")
    except (KeyboardInterrupt, EOFError):
        print("\n  Aborted.")
        sys.exit(0)

    if not password:
        print(_c("  No password entered. Exiting.", "yellow"))
        sys.exit(0)

    # Reuse check
    if username:
        print(_c(f"\n  Checking reuse history for '{username}'...", "cyan"))
        if check_password_reuse(username, password):
            print(_c(
                "  WARNING: Password REUSE DETECTED - this password was previously used.",
                "red", "bold",
            ))
            print(_c("  Please choose a different password.", "yellow"))
            sys.exit(0)
        else:
            print(_c("  No reuse detected for this account. OK", "green"))

    # Full analysis
    result = analyze_password(password, common_passwords)
    print_analysis_report(result, username=username)

    # Suggestions
    suggestions = suggest_alternatives(password)
    print_suggestions(suggestions)

    # Save to history if username provided and password is strong enough
    if username:
        rating = result["rating"]
        if rating in ("Strong", "Very Strong"):
            add_password_to_history(username, password)
            print(_c(
                f"  Password accepted and recorded in history for '{username}'.\n",
                "green",
            ))
        else:
            print(_c(
                "  Password not saved to history (too weak - please use a suggestion above).\n",
                "yellow",
            ))


def main() -> None:
    """Main entry point: parse arguments and dispatch to the correct mode."""
    parser = build_arg_parser()
    args   = parser.parse_args()

    print_banner()

    common_passwords = load_common_passwords()

    if args.generate:
        # Generate mode
        pwd = generate_strong_password(args.length)
        print(_c(f"\n  Generated strong password ({args.length} chars):", "bold"))
        print(f"  {_c(pwd, 'green', 'bold')}\n")
        # Also analyse and display the generated password
        result = analyze_password(pwd, common_passwords)
        print_analysis_report(result)
    else:
        # Interactive analysis mode
        interactive_mode(common_passwords, username=args.username)


if __name__ == "__main__":
    main()
