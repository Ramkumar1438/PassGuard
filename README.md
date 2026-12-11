
# PassGuard – Password Strength Checker

## Project Overview

PassGuard is a Python-based password strength checker developed
as part of my SkillMe Cybersecurity Internship.

## Features

- Password entropy estimation
- Common password detection
- Dictionary word detection
- Keyboard sequence detection
- Repeated character detection
- Year pattern detection
- Password strength scoring
- Automated testing using pytest

## Technologies Used

- Python 3
- pytest
- Ubuntu Linux
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PassGuard
```

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
python passguard.py
```

## Run Tests

```bash
pytest -v
```

## Entropy Formula

H = L × log2(N)

Where:

- H = Estimated entropy in bits
- L = Password length
- N = Character pool size

## Internship Milestone

SkillMe Cybersecurity Internship – Week 2

Topic: Entropy and Common Password Detection

