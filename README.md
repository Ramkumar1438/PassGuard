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

## Week 3: Safe Breach Check with k-Anonymity

PassGuard Pro now checks whether a password has appeared in known data breaches without revealing it:

1. The password is hashed locally with SHA-1.
2. Only the first 5 characters of the hash are sent to the Pwned Passwords range API.
3. The matching suffix is searched locally in the returned list.
4. Network failures show a friendly message instead of crashing.
5. Prefix responses are cached locally so repeated checks do not call the API again.

Run the breach check on its own:

```bash
python3 breach_check.py
```

Run the offline tests (the network call is mocked):

```bash
python3 -m unittest test_breach_check.py -v
```
