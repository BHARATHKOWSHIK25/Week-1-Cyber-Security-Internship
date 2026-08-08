# Password Strength Analyzer

> **Cybersecurity Internship — Week 1 Assignment**  
> *A command-line Python tool that evaluates password strength, demonstrates core cryptographic concepts, and generates secure alternatives.*

---

## Table of Contents
1. [Overview](#overview)
2. [Features](#features)
3. [Installation](#installation)
4. [Usage](#usage)
5. [Example Output](#example-output)
6. [Cybersecurity Concepts Demonstrated](#cybersecurity-concepts-demonstrated)
7. [File Structure](#file-structure)
8. [Security Design Decisions](#security-design-decisions)

---

## Overview

This tool analyses a password across four dimensions:

| Dimension | Max Points | What is measured |
|---|---|---|
| Length | 25 | Raw character count vs. best-practice minimums |
| Complexity | 30 | Presence of uppercase, lowercase, digits, special chars |
| Entropy | 25 | Mathematical bits of randomness (pool × length) |
| Common-password check | 20 | Match against 500+ known-leaked passwords |
| **Total** | **100** | Mapped to Very Weak / Weak / Moderate / Strong / Very Strong |

---

## Features

- **Length analysis** — flags passwords below 8 characters as critical; recommends 12+
- **Complexity breakdown** — character-class checklist with improvement tips
- **Entropy calculation** — quantifies strength in bits using `H = L × log₂(N)`
- **Common-password detection** — case-insensitive lookup against `common_passwords.txt`
- **Strength rating** — weighted score → one of five labels
- **Alternative suggestions** — one leet-speak mutation + two cryptographically random passwords
- **Secure password generation** — uses Python's `secrets` module (CSPRNG)
- **Password history (optional)** — SQLite database storing PBKDF2-HMAC-SHA256 salted hashes; rejects reused passwords per username
- **Hidden input** — `getpass.getpass()` prevents echoing to terminal

---

## Installation

**No external dependencies required.** Python 3.10+ only.

```bash
# Clone the repo
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer

# (Optional) create a virtual environment
python -m venv .venv
.venv\Scripts\activate   # Windows
# source .venv/bin/activate  # Linux / macOS
```

---

## Usage

### Interactive analysis (input hidden)
```bash
python password_analyzer.py
```

### With password-reuse history for a specific user
```bash
python password_analyzer.py --username alice
# Short form:
python password_analyzer.py -u alice
```

### Generate a strong random password
```bash
python password_analyzer.py --generate
# Custom length:
python password_analyzer.py --generate --length 24
# Short forms:
python password_analyzer.py -g -l 24
```

### Run the test/demo script
```bash
python test_analyzer.py
```

### Help
```bash
python password_analyzer.py --help
```

---

## Example Output

### Analysing a weak password (`123456`)
```
  PASSWORD ANALYSIS REPORT
  ------------------------------------------------------------

  LENGTH              : 6 characters
  Score               : 0/25
  Feedback            : Very short - under 8 characters (critical risk).

  COMPLEXITY
    Uppercase (A-Z)       [X]
    Lowercase (a-z)       [X]
    Digits (0-9)          [OK]
    Special chars         [X]
  Character pool size : 10
  Score               : 7/30

  ENTROPY             : 19.93 bits
  Score               : 0/25
  Assessment          : Extremely low entropy - trivially crackable.
  Formula             : 6 x log2(10) = 19.93 bits

  COMMON PASSWORD CHECK
  CRITICAL: Password found in leaked/common password lists!
  Score               : 0/20

  OVERALL SCORE       : 7/100
  Strength Rating     : Very Weak

  SUGGESTED STRONGER ALTERNATIVES
  1. Mutated variant  : 123456$83!
  2. Random (16-char) : Xk#9pLmQ!2vRsN7@
  3. Random (20-char) : bT$8qYz!3nWkPm#2Lv@j
```

### Generating a strong password
```
  Generated strong password (16 chars):
  Xk#9pLmQ!2vRsN7@

  OVERALL SCORE       : 95/100
  Strength Rating     : Very Strong
```

---

## Cybersecurity Concepts Demonstrated

### 1. Password Entropy
**Formula:** `H = L × log₂(N)`

- `H` = entropy in bits
- `L` = password length
- `N` = size of the character pool (e.g., 94 for all printable ASCII)

A password with 80+ bits of entropy is considered computationally infeasible to brute-force with modern hardware. The tool calculates this for every password and displays it.

**Example:** A 16-character password using all four character classes (pool = 94):
`H = 16 × log₂(94) ≈ 104.9 bits` — Excellent.

### 2. Salted Hashing (PBKDF2-HMAC-SHA256)
The password history feature **never stores plaintext**. Instead, for each saved password:

1. A **16-byte cryptographically random salt** is generated with `secrets.token_bytes(16)`
2. The password + salt is fed into `hashlib.pbkdf2_hmac("sha256", ..., iterations=600_000)`
3. Only the **salt** and the resulting **32-byte hash** are stored in SQLite

The salt prevents:
- **Rainbow table attacks** — identical passwords produce different hashes
- **Batch cracking** — each entry must be cracked independently

600,000 PBKDF2 iterations follow **NIST SP 800-132** recommendations, making offline brute-force attacks extremely slow.

### 3. Cryptographically Secure Random Generation
All password generation uses `secrets.choice()` and `secrets.token_bytes()` — backed by the OS CSPRNG (`/dev/urandom` on Linux, `BCryptGenRandom` on Windows). The standard `random` module is **never used** for any security-sensitive operation.

### 4. Common-Password / Breach Detection
Passwords are matched against a curated list of 500+ commonly leaked and dictionary passwords. A match results in an immediate **Very Weak** rating regardless of other scores, since any password that appears in attacker wordlists is vulnerable even if it looks complex.

### 5. Timing-Safe Comparison
When verifying password reuse, `hashlib.compare_digest()` is used instead of `==`. This prevents **timing side-channel attacks** where an attacker could determine partial hash matches by measuring response time.

---

## File Structure

```
password-strength-analyzer/
├── password_analyzer.py   # Main CLI tool (all logic)
├── test_analyzer.py       # Demo / test script (no user input required)
├── common_passwords.txt   # Bundled leaked-password wordlist
├── requirements.txt       # No external dependencies
├── .gitignore             # Excludes .db file and __pycache__
└── README.md              # This file
```

> **Note:** `password_history.db` is created automatically on first run with `--username` and is excluded from version control.

---

## Security Design Decisions

| Decision | Rationale |
|---|---|
| `getpass.getpass()` for input | Prevents password from appearing in terminal history or on-screen |
| `secrets` module for generation | OS-level CSPRNG; `random` is predictable and unsuitable for security |
| Per-entry random salt | Defeats precomputed rainbow tables and batch cracking |
| PBKDF2 with 600k iterations | NIST-recommended; makes offline attacks ~600k times slower |
| `hashlib.compare_digest` | Timing-safe equality; prevents side-channel attacks |
| Plaintext never written | Neither to disk, nor database, nor logs |
| SQLite excluded from git | `.gitignore` prevents accidental commit of local hash database |

---

*Built for Cybersecurity Internship — Week 1 | Python 3.10+ | No external dependencies*
