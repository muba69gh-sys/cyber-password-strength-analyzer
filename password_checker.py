import math
import random
import string

def generate_secure_password(length=16, include_upper=True, include_digits=True, include_special=True):
    """Generate a secure random password with specified criteria."""
    characters = string.ascii_lowercase
    
    if include_upper:
        characters += string.ascii_uppercase
    if include_digits:
        characters += string.digits
    if include_special:
        characters += "!@#$%^&*()-_+=[]{}|;:,.<>?"
    
    # Ensure at least one character from each selected category
    password_chars = [random.choice(string.ascii_lowercase)]
    
    if include_upper:
        password_chars.append(random.choice(string.ascii_uppercase))
    if include_digits:
        password_chars.append(random.choice(string.digits))
    if include_special:
        password_chars.append(random.choice("!@#$%^&*()-_+=[]{}|;:,.<>?"))
    
    # Fill the rest of the password
    remaining_length = length - len(password_chars)
    password_chars.extend(random.choice(characters) for _ in range(remaining_length))
    
    # Shuffle to avoid predictable patterns
    random.shuffle(password_chars)
    return ''.join(password_chars)


def estimate_crack_time(entropy, attempts_per_second=1e9):
    """Estimate time to crack a password based on entropy."""
    if entropy == 0:
        return 0, "Instant"
    
    # Average attempts needed = 2^(entropy-1)
    average_attempts = 2 ** (entropy - 1)
    seconds = average_attempts / attempts_per_second
    
    if seconds < 1:
        return seconds, "Less than 1 second"
    elif seconds < 60:
        return seconds, f"{seconds:.2f} seconds"
    elif seconds < 3600:
        minutes = seconds / 60
        return minutes, f"{minutes:.2f} minutes"
    elif seconds < 86400:
        hours = seconds / 3600
        return hours, f"{hours:.2f} hours"
    elif seconds < 31536000:
        days = seconds / 86400
        return days, f"{days:.2f} days"
    else:
        years = seconds / 31536000
        return years, f"{years:.2f} years"


def analyze_characters(password):

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    return {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digit,
        "special": has_special
    }


def analyze_length(password):

    length = len(password)

    if length < 8:
        status = "Weak"
    elif length < 12:
        status = "Medium"
    else:
        status = "Strong"

    return length, status


def calculate_entropy(password):

    charset_size = 0

    if any(c.islower() for c in password):
        charset_size += 26

    if any(c.isupper() for c in password):
        charset_size += 26

    if any(c.isdigit() for c in password):
        charset_size += 10

    if any(not c.isalnum() for c in password):
        charset_size += 32

    entropy = len(password) * math.log2(charset_size)

    if entropy < 40:
        strength = "Weak"
    elif entropy < 60:
        strength = "Medium"
    else:
        strength = "Strong"

    return round(entropy, 2), strength


def check_common_password(password):

    with open("common_passwords.txt", "r") as file:
        common_passwords = file.read().splitlines()

    return password.lower() in common_passwords


def calculate_final_score(password):

    score = 0
    length = len(password)

    if length >= 12:
        score += 2
    elif length >= 8:
        score += 1

    if any(c.islower() for c in password):
        score += 1

    if any(c.isupper() for c in password):
        score += 1

    if any(c.isdigit() for c in password):
        score += 1

    if any(not c.isalnum() for c in password):
        score += 1

    charset = 0

    if any(c.islower() for c in password):
        charset += 26

    if any(c.isupper() for c in password):
        charset += 26

    if any(c.isdigit() for c in password):
        charset += 10

    if any(not c.isalnum() for c in password):
        charset += 32

    entropy = len(password) * math.log2(charset)

    if entropy >= 60:
        score += 2
    elif entropy >= 40:
        score += 1

    if score <= 3:
        strength = "Weak"
    elif score <= 6:
        strength = "Medium"
    else:
        strength = "Strong"

    return score, strength