"""Names that look like a domain: what phishers register to fool its customers and staff.

The same tricks tools such as dnstwist try: a letter left out, doubled or swapped, a key
next to it, look-alike characters (0 for o, rn for m), a hyphen, words like "login" or
"secure" added, and the same name under another ending (.net, .co, ...). Only names are
made here; whether they are registered is a DNS question for the scanner.
"""

from __future__ import annotations

import re

KEYBOARD = {  # QWERTY neighbours
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij",
    "i": "uok", "o": "ipl", "p": "ol", "a": "qsz", "s": "adwx", "d": "sfec", "f": "dgrv",
    "g": "fhtb", "h": "gjyn", "j": "hkum", "k": "jli", "l": "kop", "z": "asx", "x": "zcs",
    "c": "xvd", "v": "cbf", "b": "vng", "n": "bmh", "m": "nj",
}
GLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"],
          "e": ["3"], "a": ["4"], "s": ["5"], "g": ["9"], "b": ["8"]}
GLYPH_PAIRS = [("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d")]
VOWELS = "aeiou"
WORDS = ["login", "secure", "support", "account", "verify", "online", "pay", "portal", "help",
         "app", "auth", "billing", "service"]
PREFIXES = ["my", "secure", "login", "www"]
ENDINGS = ["com", "net", "org", "co", "io", "info", "biz", "app", "online", "site", "xyz",
           "shop", "live"]
MAX_NAMES = 300
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _variants(label: str) -> list[str]:
    """Look-alikes of one label, most convincing kinds first."""
    out: list[str] = []
    n = len(label)
    for i, c in enumerate(label):                      # look-alike characters
        for g in GLYPHS.get(c, []):
            out.append(label[:i] + g + label[i + 1:])
    for a, b in GLYPH_PAIRS:
        start = label.find(a)
        while start != -1:
            out.append(label[:start] + b + label[start + len(a):])
            start = label.find(a, start + 1)
    if n > 3:                                          # a letter left out
        out += [label[:i] + label[i + 1:] for i in range(n)]
    out += [label[:i] + label[i + 1] + label[i] + label[i + 2:]  # two letters swapped
            for i in range(n - 1) if label[i] != label[i + 1]]
    out += [label[:i] + label[i] + label[i:] for i in range(n) if label[i].isalpha()]  # doubled
    for word in WORDS:                                 # words added (combosquatting)
        out += [f"{label}-{word}", f"{label}{word}"]
    for word in PREFIXES:
        out += [f"{word}-{label}", f"{word}{label}"]
    out += [label[:i] + "-" + label[i:] for i in range(1, n)]  # a hyphen
    for i, c in enumerate(label):                      # a neighbouring key
        out += [label[:i] + k + label[i + 1:] for k in KEYBOARD.get(c, "")]
    for i, c in enumerate(label):                      # another vowel
        if c in VOWELS:
            out += [label[:i] + v + label[i + 1:] for v in VOWELS if v != c]
    return out


def lookalikes(domain: str, limit: int = MAX_NAMES) -> list[str]:
    """Registrable look-alike names for a registrable domain ("example.com",
    "example.co.uk"), without the domain itself, most convincing first."""
    domain = domain.lower().strip(".")
    label, _, suffix = domain.partition(".")
    if not label or not suffix:
        return []
    names = [f"{label}.{e}" for e in ENDINGS]          # same name, another ending
    if "." in suffix:                                  # example.co.uk: also example.uk
        names.append(f"{label}.{suffix.rsplit('.', 1)[-1]}")
    names += [f"{v}.{suffix}" for v in _variants(label)]
    seen: set[str] = {domain}
    out = []
    for name in names:
        first = name.split(".", 1)[0]
        if name not in seen and _LABEL.match(first):
            seen.add(name)
            out.append(name)
    return out[:limit]
