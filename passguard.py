import getpass
import math
import re
import secrets
import string

from breach_check import breach_message, check_breach, split_hash


COMMON_PASSWORDS = {
    "abc123", "password", "123456", "12345678", "qwerty",
    "letmein", "admin", "password123", "111111",
    "iloveyou", "welcome", "monkey"
}

DICTIONARY_WORDS = {
    "password", "welcome", "monkey", "dragon", "football",
    "sunshine", "master", "shadow", "superman", "princess",
    "computer", "internet", "security", "india", "chennai"
}

KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
]

LEET_MAP = str.maketrans({
    "@": "a", "4": "a", "3": "e", "1": "i",
    "!": "i", "0": "o", "$": "s", "5": "s", "7": "t",
})

PASSPHRASE_WORDS = [
    "mango", "river", "tiger", "cloud", "pencil", "orange",
    "planet", "bridge", "coffee", "window", "forest", "silver",
]


def calculate_entropy(pw):
    charset_size = 0

    if any(c.islower() for c in pw):
        charset_size += 26
    if any(c.isupper() for c in pw):
        charset_size += 26
    if any(c.isdigit() for c in pw):
        charset_size += 10
    if any(c in string.punctuation for c in pw):
        charset_size += 32

    if charset_size == 0:
        return 0

    return round(len(pw) * math.log2(charset_size))


def has_sequence(pw):
    for i in range(len(pw) - 2):
        a, b, c = [ord(ch.lower()) for ch in pw[i:i + 3]]
        if b == a + 1 and c == b + 1:
            return True
        if b == a - 1 and c == b - 1:
            return True
    return False


def has_keyboard_walk(pw):
    lower_pw = pw.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            part = row[i:i + 4]
            if part in lower_pw or part[::-1] in lower_pw:
                return True
    return False


def find_risks(pw, name="", birth_year=""):
    lower_pw = pw.lower()
    normalized = lower_pw.translate(LEET_MAP)
    risks = []

    if lower_pw in COMMON_PASSWORDS or normalized in COMMON_PASSWORDS:
        risks.append(("Very common password", 35))

    found_words = [word for word in DICTIONARY_WORDS if word in normalized]
    if found_words:
        risks.append((f"Dictionary word found: {', '.join(found_words)}", 15))

    if name and name.lower() in normalized:
        risks.append(("Personal name/username found in password", 20))

    if birth_year and birth_year in pw:
        risks.append(("Birth year found in password", 20))

    if re.search(r"(19|20)\d\d", pw):
        risks.append(("Year/date pattern found", 10))

    if has_sequence(pw):
        risks.append(("ABC/123 sequence found", 12))

    if has_keyboard_walk(pw):
        risks.append(("Keyboard walk found, like qwerty/asdf", 12))

    if re.search(r"(.)\1\1", pw):
        risks.append(("Repeated character found, like aaa/111", 10))

    if re.search(r"(.{2,})\1", pw):
        risks.append(("Repeated block found, like abcabc", 10))

    return risks


def format_crack_time(effective_entropy):
    guesses = 2 ** max(effective_entropy - 1, 0)
    seconds = guesses / 10_000_000_000

    if seconds < 1:
        return "less than 1 second"
    if seconds < 60:
        return f"about {seconds:.0f} seconds"
    if seconds < 3600:
        return f"about {seconds / 60:.0f} minutes"
    if seconds < 86400:
        return f"about {seconds / 3600:.0f} hours"
    if seconds < 31557600:
        return f"about {seconds / 86400:.0f} days"

    years = seconds / 31557600
    if years < 1000:
        return f"about {years:.0f} years"
    return "thousands of years or more"


def analyze_password(pw, name="", birth_year=""):
    entropy = calculate_entropy(pw)
    risks = find_risks(pw, name, birth_year)
    penalty = sum(points for _, points in risks)

    effective_entropy = max(0, entropy - penalty)
    score = min(100, round(effective_entropy * 1.1))

    if pw.lower() in COMMON_PASSWORDS:
        score = min(score, 15)

    if score >= 85:
        grade, strength = "A", "Strong"
    elif score >= 70:
        grade, strength = "B", "Strong"
    elif score >= 55:
        grade, strength = "C", "Medium"
    elif score >= 40:
        grade, strength = "D", "Medium"
    else:
        grade, strength = "F", "Weak"

    tips = []
    if len(pw) < 12:
        tips.append("Use at least 12 characters. 16 or more is better.")
    if not any(c.islower() for c in pw):
        tips.append("Add at least one lowercase letter.")
    if not any(c.isupper() for c in pw):
        tips.append("Add at least one uppercase letter.")
    if not any(c.isdigit() for c in pw):
        tips.append("Add at least one number.")
    if not any(c in string.punctuation for c in pw):
        tips.append("Add at least one symbol, like !, @, # or $.")
    if risks:
        tips.append("Remove personal details, dictionary words, dates and patterns.")

    return {
        "score": score,
        "grade": grade,
        "strength": strength,
        "entropy": entropy,
        "effective_entropy": effective_entropy,
        "crack_time": format_crack_time(effective_entropy),
        "risks": risks,
        "tips": tips,
    }


def suggest_passphrase():
    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(4)]
    number = secrets.randbelow(90) + 10
    symbol = secrets.choice("!@#$%")
    return "-".join(words) + f"-{number}{symbol}"


def strength_bar(score):
    filled = score // 10
    return "█" * filled + "░" * (10 - filled)


def main():
    print("PassGuard Pro - Attacker Simulation Password Checker")
    name = input("Your name or username (optional, press Enter to skip): ")
    birth_year = input("Birth year (optional, press Enter to skip): ")
    password = getpass.getpass("Enter password: ")

    result = analyze_password(password, name, birth_year)

    print(f"\nScore: {result['score']}/100")
    print(f"Grade: {result['grade']}")
    print(f"Strength: {result['strength']}  [{strength_bar(result['score'])}]")
    print(f"Entropy: {result['entropy']} bits")
    print(f"Effective entropy: {result['effective_entropy']} bits")
    print(f"Estimated offline crack time: {result['crack_time']}")

    if result["risks"]:
        print("\nAttacker risks found:")
        for risk, penalty in result["risks"]:
            print(f"- {risk} (-{penalty} bits)")

    if result["tips"]:
        print("\nTips:")
        for tip in result["tips"]:
            print("-", tip)

    if result["strength"] != "Strong":
        print("\nExample strong passphrase:")
        print(suggest_passphrase())

    print("\nBreach check (k-anonymity):")
    prefix, _suffix = split_hash(password)
    print(f"Only this 5-character hash prefix is sent: {prefix}")
    print(breach_message(*check_breach(password)))

    print("\nPrivacy note: Your password itself was never printed, saved or sent.")


if __name__ == "__main__":
    main()
