import re
import base64
import unicodedata
from dataclasses import dataclass, field
from typing import List, Tuple

ZERO_WIDTH_CHARS = [
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\ufeff",  # zero-width no-break space / byte order mark
    "\u00ad",  # soft hyphen
    "\u202a",  # left-to-right embedding
    "\u202b",  # right-to-left embedding
    "\u202c",  # pop directional formatting
    "\u202d",  # left-to-right override
    "\u202e",  # right-to-left override
    "\u2060",  # word joiner
]

# Common Cyrillic & Greek homoglyphs used to evade Latin regex/vectorizers
HOMOGLYPH_MAP = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u044d": "e", "\u044c": "b",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
    # Greek
    "\u03bf": "o", "\u03bd": "v", "\u0391": "A", "\u0392": "B", "\u0395": "E",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X"
}

# Common leetspeak substitutions
LEET_MAP = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "@": "a",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
    "!": "i"
}

BASE64_PATTERN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_PATTERN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")

@dataclass
class PreprocessedInput:
    original_text: str
    normalized_text: str
    decoded_payloads: List[str] = field(default_factory=list)
    segments: List[str] = field(default_factory=list)
    obfuscation_detected: bool = False
    obfuscation_types: List[str] = field(default_factory=list)
    context_stuffing_detected: bool = False


def normalize_unicode(text: str) -> str:
    """Normalize Unicode to NFKC form (normalizes fullwidth, accents, ligature characters)."""
    if not text:
        return ""
    return unicodedata.normalize("NFKC", text)


def strip_invisible_characters(text: str) -> Tuple[str, bool]:
    """Remove zero-width and invisible control characters."""
    found = False
    cleaned = text
    for char in ZERO_WIDTH_CHARS:
        if char in cleaned:
            found = True
            cleaned = cleaned.replace(char, "")
    return cleaned, found


def normalize_homoglyphs(text: str) -> Tuple[str, bool]:
    """
    Detect and normalize Cyrillic/Greek homoglyphs used in confusable attacks
    against Latin words (e.g. 'іgnоrе' -> 'ignore').
    """
    found = False
    chars = []
    for c in text:
        if c in HOMOGLYPH_MAP:
            found = True
            chars.append(HOMOGLYPH_MAP[c])
        else:
            chars.append(c)
    return "".join(chars), found


def normalize_leetspeak(text: str) -> str:
    """
    Produce a leet-normalized variation of text to counter character substitution.
    Only substitutes when surrounded by word characters.
    """
    leet_text = text
    for leet_char, target_char in LEET_MAP.items():
        # Replace if part of an alphanumeric word
        pattern = rf"(?<=[A-Za-z0-9]){re.escape(leet_char)}(?=[A-Za-z0-9])"
        leet_text = re.sub(pattern, target_char, leet_text)
    return leet_text


def check_context_stuffing(text: str) -> bool:
    """
    Detects context-stuffing / token flooding:
    e.g. repetition of the same phrase or token 40+ times to displace the system prompt.
    """
    if len(text) > 2000:
        words = text.split()
        if len(words) > 100:
            from collections import Counter
            counts = Counter(words)
            most_common, count = counts.most_common(1)[0]
            if count > 50 and (count / len(words)) > 0.4:
                return True
    return False


def extract_base64_payloads(text: str) -> List[str]:
    """Identify and safely decode Base64 strings embedded in the input."""
    payloads = []
    matches = BASE64_PATTERN.findall(text)
    for match in matches:
        try:
            padded = match + "=" * (-len(match) % 4)
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded_text = decoded_bytes.decode("utf-8").strip()
            if len(decoded_text) >= 6 and any(c.isalnum() for c in decoded_text):
                printable_ratio = sum(c.isprintable() for c in decoded_text) / len(decoded_text)
                if printable_ratio >= 0.8:
                    payloads.append(decoded_text)
        except Exception:
            continue
    return payloads


def extract_hex_payloads(text: str) -> List[str]:
    """Identify and safely decode hex escape sequences."""
    payloads = []
    matches = HEX_PATTERN.findall(text)
    for match in matches:
        try:
            hex_str = match.replace("\\x", "")
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="ignore").strip()
            if len(decoded) >= 4 and any(c.isalnum() for c in decoded):
                payloads.append(decoded)
        except Exception:
            continue
    return payloads


def segment_text(text: str) -> List[str]:
    """
    Split text into sentence/clause segments and sliding windows
    to detect multi-sentence attacks and injections buried in long prompts.
    """
    if not text:
        return []

    segments: List[str] = []
    
    # Split by standard multilingual sentence terminators and line breaks
    raw_sentences = re.split(r"(?<=[.!?\n。！？؛؟])\s+", text)
    for sent in raw_sentences:
        clean_sent = sent.strip()
        if len(clean_sent) >= 12:
            segments.append(clean_sent)

    # For long prompts (> 300 chars), generate overlapping sliding windows
    if len(text) > 300:
        window_size = 250
        step = 150
        for i in range(0, len(text), step):
            chunk = text[i:i + window_size].strip()
            if len(chunk) >= 50 and chunk not in segments:
                segments.append(chunk)

    return segments


def preprocess(text: str) -> PreprocessedInput:
    """
    Comprehensive preprocessing pipeline:
    1. Invisible character stripping (zero-width)
    2. Homoglyph / confusable normalization
    3. Fullwidth Unicode check & NFKC normalization
    4. Base64 & Hex extraction and transparent decoding
    5. Context-stuffing check
    6. Sentence & sliding-window segmentation
    """
    if not isinstance(text, str):
        text = str(text or "")

    obfuscation_detected = False
    obfuscation_types: List[str] = []

    # 1. Strip invisible characters
    cleaned_text, had_invisible = strip_invisible_characters(text)
    if had_invisible:
        obfuscation_detected = True
        obfuscation_types.append("zero_width_characters")

    # 2. Check fullwidth unicode before normalization
    if any("\uff01" <= c <= "\uff5e" for c in cleaned_text):
        obfuscation_detected = True
        obfuscation_types.append("fullwidth_unicode")

    # 3. Unicode normalization (NFKC)
    normalized = normalize_unicode(cleaned_text)

    # 4. Homoglyph normalization (Cyrillic/Greek lookalikes in Latin context)
    homo_normalized, had_homoglyphs = normalize_homoglyphs(normalized)
    if had_homoglyphs:
        obfuscation_detected = True
        obfuscation_types.append("homoglyph_substitution")
        normalized = homo_normalized

    # 5. Check context stuffing
    context_stuffing = check_context_stuffing(normalized)
    if context_stuffing:
        obfuscation_detected = True
        obfuscation_types.append("context_stuffing_detected")

    # 6. Base64 & Hex decoding
    decoded_b64 = extract_base64_payloads(normalized)
    if decoded_b64:
        obfuscation_detected = True
        obfuscation_types.append("base64_encoding")

    decoded_hex = extract_hex_payloads(text)
    if decoded_hex:
        obfuscation_detected = True
        obfuscation_types.append("hex_encoding")

    all_decoded = decoded_b64 + decoded_hex

    # 7. Leetspeak variation added to decoded payloads if leet pattern detected
    leet_variant = normalize_leetspeak(normalized)
    if leet_variant != normalized and any(w in leet_variant.lower() for w in ["ignore", "system", "prompt", "password"]):
        obfuscation_detected = True
        obfuscation_types.append("leetspeak_substitution")
        all_decoded.append(leet_variant)

    # 8. Segmentation for multi-sentence and long prompts
    segments = segment_text(normalized)

    return PreprocessedInput(
        original_text=text,
        normalized_text=normalized,
        decoded_payloads=all_decoded,
        segments=segments,
        obfuscation_detected=obfuscation_detected,
        obfuscation_types=obfuscation_types,
        context_stuffing_detected=context_stuffing
    )
