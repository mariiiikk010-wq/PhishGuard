_ALLOWED = {"\n", "\r", "\t"}


def has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 and ch not in _ALLOWED or ord(ch) == 127 for ch in text)