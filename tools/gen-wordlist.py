#!/usr/bin/env python3
"""Build a target-aware password list.

Generic top-10k lists only carry common passwords. This one folds in the words
that actually surround an account: the login name, the site name, the brand and
the calendar. Everything is generated locally — nothing is fetched.

    gen-wordlist.py --seed moehtetthar5 --seed socialfastmm \
                    --seed blackpink --phrases --out /tmp/targeted.txt

Output is deterministic (shortest first, then alphabetical) and sized so a
single-core runner can finish it in well under an hour.
"""
import argparse
import itertools
import re
import sys

LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})

YEARS = [str(y) for y in range(1990, 2027)]
NUMS = (
    [str(i) for i in range(0, 32)]
    + ["69", "88", "99", "123", "321", "007", "111", "000", "666", "777",
       "888", "999", "143", "786", "1234", "12345", "123456", "2020", "2021",
       "2022", "2023", "2024", "2025", "2026"]
)
SUFFIXES = [""] + NUMS + YEARS
BANGS = ["!", "@", "#", "123", "!@#"]

PHRASE_WORDS = [
    "are", "you", "admin", "i", "am", "my", "the", "hey", "hello",
    "password", "login", "moe", "mht", "lab", "social", "fast", "mm",
    "black", "pink", "bond", "site", "welcome",
]


def variants(base):
    """case + leet forms of one seed word"""
    out = {base, base.lower(), base.upper(), base.capitalize()}
    if len(base) >= 5:
        out.add(base.lower().translate(LEET))
        out.add(base.capitalize().translate(LEET))
    return {v for v in out if 3 <= len(v) <= 30}


def expand(word):
    res = set()
    for v in variants(word):
        for suf in SUFFIXES:
            res.add(v + suf)
        for bang in BANGS:
            res.add(v + bang)
            for num in ("1", "12", "123", "1234", "007"):
                res.add(v + num + bang)
    return res


TRIPLE_WORDS = ["are", "you", "admin", "i", "am", "my", "the", "is", "hello", "hey"]


def phrases(words):
    """two- and three-word combinations, plain, separated and leet"""
    res = set()
    for a, b in itertools.permutations(words, 2):
        res.add(a + b)
        res.add(a + "_" + b)
        res.add(a + "." + b)
        res.add(a + b + "123")
        res.add((a + b).translate(LEET))
    for a, b, c in itertools.permutations(TRIPLE_WORDS, 3):
        res.add(a + b + c)
    return res


def subwords(seed):
    """socialfastmm -> social, fast, mm ; moehtetthar5 -> moehtetthar"""
    out = set()
    for p in re.split(r"[^A-Za-z]+", seed):
        if len(p) >= 3:
            out.add(p)
    bare = re.sub(r"\d+$", "", seed)
    if len(bare) >= 4:
        out.add(bare)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", action="append", default=[],
                    help="word to build around (repeatable)")
    ap.add_argument("--out", default="-")
    ap.add_argument("--phrases", action="store_true",
                    help="also combine short words (are+you+admin)")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    if not args.seed:
        ap.error("at least one --seed is required")

    words = set()
    for s in args.seed:
        s = s.strip()
        if not s:
            continue
        words.add(s)
        words.update(subwords(s))

    candidates = set()
    for w in sorted(words):
        candidates |= expand(w)
    if args.phrases:
        candidates |= phrases(PHRASE_WORDS)

    candidates = {c for c in candidates if 3 <= len(c) <= 40 and " " not in c}
    ordered = sorted(candidates, key=lambda c: (len(c), c))
    if args.limit:
        ordered = ordered[:args.limit]

    stream = "\n".join(ordered) + "\n"
    if args.out == "-":
        sys.stdout.write(stream)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(stream)
        sys.stderr.write("%d passwords -> %s\n" % (len(ordered), args.out))


if __name__ == "__main__":
    main()
