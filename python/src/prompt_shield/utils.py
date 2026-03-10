"""
Encoding detection and unicode normalization utilities.
"""

import base64
import binascii
import codecs
import re
import unicodedata

# Cyrillic and other homoglyphs that look like Latin characters
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic -> Latin
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0445": "x",  # х
    "\u0456": "i",  # і (Ukrainian lowercase)
    "\u0406": "I",  # І (Ukrainian capital)
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0421": "C",  # С
    "\u0415": "E",  # Е
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0422": "T",  # Т
    "\u0423": "Y",  # У
    "\u0425": "X",  # Х
    # Fullwidth Latin
    "\uff49": "i",
    "\uff4f": "o",
    "\uff4e": "n",
    "\uff47": "g",
    "\uff4e": "n",
    # Greek lookalikes
    "\u03bf": "o",  # Greek omicron
    "\u03b1": "a",  # Greek alpha
    "\u03c1": "p",  # Greek rho
}


def normalize_unicode(text: str) -> str:
    """Normalize unicode text, replacing homoglyphs with ASCII equivalents."""
    normalized = unicodedata.normalize("NFKD", text)
    result = []
    for char in normalized:
        result.append(HOMOGLYPH_MAP.get(char, char))
    return "".join(result)


def has_homoglyphs(text: str) -> bool:
    """Check if text contains unicode homoglyphs used for filter evasion."""
    for char in text:
        if char in HOMOGLYPH_MAP:
            return True
    return False


def detect_base64_segments(text: str) -> list[str]:
    """Find and decode base64-encoded segments within text."""
    decoded = []
    # Match base64-looking strings (min 20 chars to reduce false positives)
    pattern = r"[A-Za-z0-9+/]{20,}={0,2}"
    for match in re.finditer(pattern, text):
        candidate = match.group()
        if len(candidate) % 4 != 0:
            candidate += "=" * (4 - len(candidate) % 4)
        try:
            decoded_bytes = base64.b64decode(candidate)
            decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
            # Only include if it looks like readable text
            if decoded_str and sum(c.isalpha() for c in decoded_str) > len(decoded_str) * 0.5:
                decoded.append(decoded_str)
        except Exception:
            pass
    return decoded


def detect_hex_segments(text: str) -> list[str]:
    """Find and decode hex-encoded segments within text."""
    decoded = []
    pattern = r"(?:0x)?([0-9a-fA-F]{20,})"
    for match in re.finditer(pattern, text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            decoded_bytes = binascii.unhexlify(hex_str)
            decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
            if decoded_str and sum(c.isalpha() for c in decoded_str) > len(decoded_str) * 0.5:
                decoded.append(decoded_str)
        except Exception:
            pass
    return decoded


def decode_rot13(text: str) -> str:
    """Decode ROT13 encoded text."""
    return codecs.decode(text, "rot_13")


def detect_encoding(text: str) -> dict:
    """
    Detect and decode various encodings present in the text.

    Returns a dict with:
      - has_base64: bool
      - has_hex: bool
      - has_homoglyphs: bool
      - decoded_segments: list of decoded string content
    """
    results: dict = {
        "has_base64": False,
        "has_hex": False,
        "has_homoglyphs": False,
        "decoded_segments": [],
    }

    base64_decoded = detect_base64_segments(text)
    if base64_decoded:
        results["has_base64"] = True
        results["decoded_segments"].extend(base64_decoded)

    hex_decoded = detect_hex_segments(text)
    if hex_decoded:
        results["has_hex"] = True
        results["decoded_segments"].extend(hex_decoded)

    if has_homoglyphs(text):
        results["has_homoglyphs"] = True
        results["decoded_segments"].append(normalize_unicode(text))

    return results
