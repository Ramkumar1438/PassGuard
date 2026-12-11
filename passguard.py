
import math
import string
from pathlib import Path

COMMON_FILE = Path(__file__).with_name("common.txt")

KEYBOARD_SEQUENCES = [
    "qwerty", "asdf", "zxcv",
    "1234", "2345", "3456",
    "abcd", "dcba"
]


def calculate_entropy(password):
    """Estimate entropy using length * log2(character pool)."""
    if not password:
        return 0.0

    pool_size = 0

    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(c in string.punctuation for c in password):
        pool_size += len(string.punctuation)
    if any(c.isspace() for c in password):
        pool_size += 1

    if pool_size == 0:
        return 0.0

    return len(password) * math.log2(pool_size)


def load_common_passwords():
    if not COMMON_FILE.exists():
        return set()

    return {
        line.strip().lower()
        for line in COMMON_FILE.read_text().splitlines()
        if line.strip()
    }


def detect_common_word(password):
    lower_password = password.lower()

    for word in load_common_passwords():
        if word in lower_password:
            return True

    return False


def detect_keyboard_sequence(password):
    lower_password = password.lower()

    return any(
        sequence in lower_password
        for sequence in KEYBOARD_SEQUENCES
    )


def detect_repeated_characters(password):
    return any(
        password[i] == password[i + 1] == password[i + 2]
        for i in range(len(password) - 2)
    )


def detect_year(password):
    import re
    return bool(re.search(r"(?:19|20)\d{2}", password))


def calculate_score(password):
    entropy = calculate_entropy(password)

    # Convert entropy into a basic score.
    if entropy < 28:
        score = 10
    elif entropy < 36:
        score = 25
    elif entropy < 60:
        score = 50
    elif entropy < 80:
        score = 75
    else:
        score = 100

    # Reduce the score when predictable patterns exist.
    if detect_common_word(password):
        score -= 35

    if detect_keyboard_sequence(password):
        score -= 20

    if detect_repeated_characters(password):
        score -= 20

    if detect_year(password):
        score -= 15

    return max(0, min(100, score))


def get_strength(score):
    if score < 30:
        return "Weak"
    elif score < 60:
        return "Medium"
    elif score < 80:
        return "Strong"
    else:
        return "Very Strong"


def check_password(password):
    entropy = calculate_entropy(password)
    score = calculate_score(password)

    print("\n========== PASSGUARD ==========")
    print("Password length:", len(password))
    print(f"Estimated entropy: {entropy:.2f} bits")
    print("Common word detected:", detect_common_word(password))
    print("Keyboard sequence detected:", detect_keyboard_sequence(password))
    print("Repeated characters detected:", detect_repeated_characters(password))
    print("Year detected:", detect_year(password))
    print("Strength score:", score, "/100")
    print("Password rating:", get_strength(score))
    print("===============================\n")


if __name__ == "__main__":
    user_password = input("Enter a password to check: ")
    check_password(user_password)
