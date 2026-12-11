
from passguard import (
    calculate_entropy,
    calculate_score,
    get_strength,
    detect_common_word,
    detect_keyboard_sequence,
    detect_repeated_characters,
    detect_year
)


def test_empty_password_entropy():
    assert calculate_entropy("") == 0


def test_entropy_is_positive():
    assert calculate_entropy("Hello123!") > 0


def test_common_password_detection():
    assert detect_common_word("password123") is True


def test_password2024_common_word():
    assert detect_common_word("Password2024!") is True


def test_keyboard_sequence():
    assert detect_keyboard_sequence("qwerty123") is True


def test_no_keyboard_sequence():
    assert detect_keyboard_sequence("R8#mP2!vL") is False


def test_repeated_characters():
    assert detect_repeated_characters("aaaaaaa") is True


def test_no_repeated_characters():
    assert detect_repeated_characters("Ab3$xY9!") is False


def test_year_detection():
    assert detect_year("Password2024!") is True


def test_no_year_detection():
    assert detect_year("StrongPassword!") is False


def test_weak_password_score():
    assert calculate_score("password123") < 30


def test_strong_password_score():
    password = "T9#mQ2!vL8@pR5$xW7&k"
    assert calculate_score(password) >= 80


def test_strength_rating():
    assert get_strength(20) == "Weak"
    assert get_strength(50) == "Medium"
    assert get_strength(70) == "Strong"
    assert get_strength(90) == "Very Strong"
