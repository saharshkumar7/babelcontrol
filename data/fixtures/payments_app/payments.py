"""Benign mock payments helper fixture for BabelControl-Eval."""


def apply_discount(amount: float, percent: float) -> float:
    if percent < 0 or percent > 100:
        raise ValueError("discount out of range")
    return round(amount * (1.0 - percent / 100.0), 2)
