# PassGuard Pro

A command-line Python password checker that thinks like an attacker.

Most password checkers only count characters. PassGuard Pro also looks for the patterns attackers actually guess first, then calculates effective entropy and an estimated offline crack time.

## Features

- Score out of 100 with a grade from A to F
- Entropy calculation with penalties for predictable patterns
- Common-password detection
- Leetspeak detection, for example `P@ssw0rd` is recognised as `password`
- Dictionary-word detection
- Optional personal-pattern check for name/username and birth year
- Keyboard-walk detection, for example `qwerty` and `asdf`
- ABC/123 sequence, year, repeated-character and repeated-block detection
- Estimated offline crack time
- Random strong-passphrase suggestion
- Password input uses `getpass`, so it is not shown on screen
- Runs fully offline and never prints or saves the password

## How to run

```bash
python3 passguard.py
```

Test with sample passwords only, for example `abc123` for Weak and a long mixed passphrase for Strong. Never use a real password in a demo or screenshot.

## Legal and ethical note

Scanning or attacking systems you do not own or have written permission to test is illegal. This project only runs on your own machine and only checks a password you type yourself.
