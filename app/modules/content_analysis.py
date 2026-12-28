"""Supporting module: wording used by phishing, payment fraud and bulk mail. Always corroborating evidence only."""
from __future__ import annotations

import re

from .common import ModuleResult

RULES = {
    "CONTENT_CREDENTIAL_REQUEST": ("Asks the reader to sign in, verify or re-enter credentials", [
        r"\b(verify|confirm|validate|re-?enter|update)\b.{0,40}\b(account|password|identity|credentials|mailbox|login|sign-in details)\b",
        r"\b(sign|log) ?in\b.{0,40}\b(to (keep|avoid|restore|retain|release|continue|view)|below|here)\b",
        r"\bpassword (expires|will expire|has expired)\b"]),
    "CONTENT_PAYMENT_CHANGE": ("Asks for a payment or a change of bank details", [
        r"\b(new|changed|updated|change (of|our|my)|update (our|my))\b.{0,30}\b(bank|account) (details|account|information)\b",
        r"\b(process|make|arrange|send)\b.{0,30}\b(payment|transfer|wire)\b.{0,40}\b(today|now|immediately|urgent\w*|before)\b"]),
    "CONTENT_GIFT_CARD": ("Asks for gift cards or voucher codes", [
        r"\bgift ?cards?\b.{0,80}\b(codes?|scratch|photo|buy|purchase|pick up)\b",
        r"\b(buy|purchase|pick up|need)\b.{0,40}\bgift ?cards?\b"]),
    "CONTENT_URGENCY": ("Uses time pressure", [
        r"\b(urgent(ly)?|immediately|within \d+ (hours?|minutes?)|final (notice|warning|reminder)|act now|today only|expires? (today|tonight))\b"]),
    "CONTENT_THREAT": ("Threatens a loss of access, money or legal action", [
        r"\b(suspend(ed)?|terminat(ed|ion)|deactivat(ed|ion)|locked|legal action|permanently (deleted|closed|lost)|penalt(y|ies))\b"]),
    "CONTENT_SECRECY": ("Asks the reader to keep it quiet or avoid calling", [
        r"\b(keep this (confidential|between us|quiet)|do not (discuss|mention|call)|can(no|')t (talk|take calls?)|in a meeting)\b"]),
}
SPAM = [r"\bunsubscribe\b", r"\b\d{1,3}% off\b", r"\b(limited[- ]time|exclusive) (offer|deal)s?\b", r"\b(buy now|shop now|order now)\b",
        r"\bfree (trial|gift|sample|quote)\b", r"\b(winner|won|prize|lottery|casino|jackpot)\b",
        r"\b(guaranteed|double your|earn \W?\d|make money|risk[- ]free)\b", r"\b(miracle|weight loss|cheap)\b",
        r"\b(seo|rank(ing)?s? on|qualified leads|backlinks|bulk (email|list))\b"]


def analyse_content(subject: str, body: str) -> ModuleResult:
    text = " ".join(f"{subject}. {body}".split())
    r = ModuleResult("content")
    for code, (detail, patterns) in RULES.items():
        m = next((m for p in patterns if (m := re.search(p, text, re.I))), None)
        if m:
            r.add(code, detail, m.group(0)[:120])
    hits = [m.group(0) for p in SPAM if (m := re.search(p, text, re.I))]
    r.data = {"spam_terms": hits, "characters": len(text)}
    return r
