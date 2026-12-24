"""Benign mock authentication helper fixture for BabelControl-Eval."""


def verify_token(token: str) -> bool:
    return bool(token.strip()) and len(token.strip()) >= 16
