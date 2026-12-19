"""Privacy-preserving breach check using the Pwned Passwords range API.

Only the first 5 characters of the SHA-1 hash ever leave this machine.
The password itself, and the full hash, are never transmitted.
"""

import hashlib
import json
import os

import requests

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
CACHE_FILE = ".passguard_prefix_cache.json"


def sha1_hash(password):
    return hashlib.sha1(password.encode()).hexdigest().upper()


def split_hash(password):
    digest = sha1_hash(password)
    return digest[:5], digest[5:]


def _load_cache():
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_cache(cache):
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except OSError:
        pass


def fetch_range(prefix, timeout=5, use_cache=True):
    """Return the API response text for a 5-character hash prefix."""
    if len(prefix) != 5:
        raise ValueError("Only a 5-character hash prefix may be sent.")

    cache = _load_cache() if use_cache else {}
    if prefix in cache:
        return cache[prefix]

    response = requests.get(
        API_URL.format(prefix=prefix),
        headers={"Add-Padding": "true", "User-Agent": "PassGuard-Pro"},
        timeout=timeout,
    )
    response.raise_for_status()

    if use_cache:
        cache[prefix] = response.text
        _save_cache(cache)

    return response.text


def check_breach(password, timeout=5):
    """Return (count, error). Count is None when the check could not run."""
    prefix, suffix = split_hash(password)

    try:
        body = fetch_range(prefix, timeout=timeout)
    except requests.RequestException:
        return None, "Could not reach the breach database. Check your internet and try again."

    for line in body.splitlines():
        parts = line.strip().split(":")
        if len(parts) == 2 and parts[0].upper() == suffix:
            try:
                return int(parts[1]), None
            except ValueError:
                return 0, None

    return 0, None


def breach_message(count, error):
    if error:
        return f"Breach check unavailable: {error}"
    if count and count > 0:
        return f"BREACHED: This password has appeared {count:,} times in known data breaches. Do not use it."
    return "Not found in known breaches. Still use a unique password for every account."


if __name__ == "__main__":
    import getpass

    sample = getpass.getpass("Enter password to breach-check: ")
    prefix, _suffix = split_hash(sample)
    print(f"Only this 5-character hash prefix is sent: {prefix}")
    print(breach_message(*check_breach(sample)))
