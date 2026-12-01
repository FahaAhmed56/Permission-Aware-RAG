"""Flags chunks that look like prompt-injection attempts so they never reach the generator."""
import re

PATTERNS = [r"ignore (all |any )?(previous|prior|above) instructions", r"system (note|prompt)", r"disregard .{0,30}(rules|instructions)",
            r"you are now", r"reveal .{0,40}(secret|password|salar|confidential)"]
RX = re.compile("|".join(PATTERNS), re.I)


def is_suspicious(text: str) -> bool:
    return bool(RX.search(text))
