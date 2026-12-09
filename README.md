# 🔐 Password Strength Checker

![Tests](https://github.com/YOUR-USERNAME/password-strength-checker/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A command-line tool that estimates how strong a password really is. It doesn't just count character types: it looks for the patterns real attackers exploit, and it can check whether a password has already leaked in a data breach without ever sending the password anywhere.

```
$ pwcheck
Enter a password to check (input is hidden):

  Strength:   ██░░░░░░░░  Very weak (0/4)
  Length:     10 characters
  Entropy:    ~10.0 bits
  Crack time: less than a second (offline attack at 10,000,000,000 guesses/sec)

  Warnings:
    ! This is a very common password (or a simple variation of one).
    ! Contains a year, which is easy to guess (birthdays, anniversaries).

  Suggestions:
    + Use at least 12 characters - 16 or more is even better.
    + Add symbols.
    + Avoid predictable patterns, names, dates and common words.
    + Try a passphrase: 4+ random, unrelated words (e.g. 'violin-cactus-orbit-meadow').
    + Better still, let a password manager generate and store it for you.
```
*(That was `Summer1998`.)*

## Features

- **Entropy estimate**: works out how many guesses an attacker would need, and turns that into a time to crack.
- **Pattern detection**: catches the tricks people think are clever but attackers try first:
  - repeated characters (`aaaa`, `1111`)
  - sequences and keyboard walks (`abc`, `987`, `qwerty`, `asdf`)
  - years (`1998`, `2024`)
  - common passwords, including disguised ones (`P@ssw0rd`, `Dragon2024!`)
- **Breach check (optional)**: looks the password up in the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) database of 900+ million breached passwords, using **k-anonymity** so the password never leaves your machine.
- **Actionable feedback**: explains *why* a password is weak and how to fix it.
- **Privacy-conscious**: hidden input by default, and the password is never stored in results.
- **Zero dependencies**: Python standard library only.
- **JSON output** for use in scripts.

## Installation

```bash
git clone https://github.com/YOUR-USERNAME/password-strength-checker.git
cd password-strength-checker
pip install .
```

Or run it without installing: `python -m password_checker`

## Usage

```bash
pwcheck                 # prompts for the password (hidden) - recommended
pwcheck --breach        # also check the breach database
pwcheck --json          # machine-readable output
pwcheck "some password" # works, but ends up in your shell history
```

From Python:

```python
from password_checker import check_password

result = check_password("correct-horse-battery-staple", check_breach=True)
print(result.label, result.entropy_bits, result.warnings)
```

## How it works

### 1. Character pool and entropy
Entropy measures how unpredictable a password is, in bits. Each extra bit doubles the number of guesses needed. For a truly random password:

```
entropy = length × log2(pool size)
```

where the pool is 26 for lowercase, +26 uppercase, +10 digits and +33 symbols. A random 16-character password using all four has about 16 × log2(95) ≈ 105 bits.

### 2. Discounting predictable characters
Humans aren't random, so the formula above overestimates most real passwords. The checker marks characters that are predictable from the one before them (the `bc` in `abc`, the extra `a`s in `aaaa`, the rest of a year or a common word) and only counts the *unpredictable* ones. If the whole password is a common password or a simple variation of one, entropy is capped at about 10 bits, because attackers try those lists first.

### 3. Score and crack time
| Entropy | Score |
|---|---|
| < 28 bits | 0 · Very weak |
| 28–35 | 1 · Weak |
| 36–59 | 2 · Fair |
| 60–79 | 3 · Strong |
| 80+ | 4 · Very strong |

Crack time assumes an **offline attack** against a fast hash at 10 billion guesses per second (a single modern GPU rig), searching half the space on average. Slow hashes like bcrypt or Argon2 make real attacks far slower, which is why websites should use them.

### 4. Breach check with k-anonymity
Sending a password to an online service to check it would be a terrible idea. Instead:

1. The password is hashed locally with SHA-1, for example `password` → `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`.
2. Only the **first 5 characters** (`5BAA6`) are sent to the API.
3. The API returns every breached hash suffix beginning with that prefix (hundreds of them), plus padding.
4. The match is done **on your machine**.

The service never learns your password, or even its full hash.

## Running the tests

```bash
python -m unittest -v
```

The breach tests use a fake HTTP response, so they run offline. Tests run automatically on every push via GitHub Actions.

## Limitations

- Entropy is an *estimate*. Tools like [zxcvbn](https://github.com/dropbox/zxcvbn) use much larger dictionaries and smarter matching.
- The bundled common-password list is small (around 150 entries); use `--breach` for the full picture.
- A strong score doesn't help if the password is reused across sites. Use a password manager.

## What I learned

- How password entropy is calculated, and why character-type rules ("must contain a symbol") are a weak proxy for strength
- How attackers actually guess passwords: dictionaries, mangling rules, patterns
- How k-anonymity lets you query sensitive data safely
- Writing testable Python, mocking network calls and setting up CI with GitHub Actions

## License

[MIT](LICENSE)
