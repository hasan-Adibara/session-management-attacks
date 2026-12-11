#!/usr/bin/env python3
# LAB-ONLY: passive session-token and Set-Cookie auditor. Reads tokens/cookie
# headers YOU collected from YOUR OWN lab app (default: embedded synthetic
# fixtures). No login attempts, no replays, no third-party traffic -- it is the
# measurement half of the two-session method, not the attack. Proves the README's
# entropy honesty argument (structure beats entropy math) and the cookie-attribute
# perimeter checks (Secure/HttpOnly/SameSite/bare-domain/__Host- promises).
# Expected output: per-token entropy + structure verdicts, per-cookie attribute
# findings, and on --selftest assertions that UUIDv4 reads strong while a
# sequential token and a bare-domain cookie are flagged.
import argparse
import math
import re
import sys
import uuid
from collections import Counter

# Synthetic Set-Cookie headers in the shapes that decide the findings:
# a promise-breaking __Host- cookie, a bare-domain perimeter expander, a
# flagless session cookie, and a correctly configured one for contrast.
HEADERS = [
    "__Host-sid=abc123; Domain=corp.com; Path=/; Secure",
    "sid=tok9f2; Domain=corp.com; Path=/",
    "session=deadbeef; Path=/app; HttpOnly",
    "session=feedface; Domain=app.corp.com; Path=/; Secure; HttpOnly; SameSite=Lax",
]


def shannon_bits(s):
    # per-character entropy of the observed sample, times length = upper bound
    # on the token's search space. Honest sizing: report both, and say clearly
    # that structure caps the real bits below this.
    if not s:
        return 0.0, 0.0
    counts = Counter(s)
    n = len(s)
    h = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return h, h * n


def structure_verdict(tok):
    # Structure findings pay better than entropy math on modern stacks: a
    # UUIDv1 leaks a MAC-derived node field, a UUID4 pattern reads 122 bits,
    # and anything monotonic is a taking-candy counter.
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}", tok, re.I):
        return "UUIDv1: node field can leak the generator's MAC -- flag"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", tok, re.I):
        return "UUIDv4 pattern: ~122 random bits, platform RNG fine -- no finding"
    if re.fullmatch(r"\d+", tok):
        return "purely numeric: treat as sequential until proven wrong -- flag"
    if re.fullmatch(r"(deadbeef|cafebabe|feedface)+", tok.lower()):
        return "hex of repeated constants: hard-coded token shape -- flag"
    return "no obvious structure in sample; collect more tokens before clearing"


def audit_token(tok, label):
    h, total = shannon_bits(tok)
    print("token %s: len=%d  per-char=%.2f bits  sample-space~%.0f bits"
          % (label, len(tok), h, total))
    print("  structure: %s" % structure_verdict(tok))


def audit_cookie(header):
    name, _, rest = header.partition("=")
    attrs = {a.strip().split("=", 1)[0].lower() for a in rest.split(";") if a.strip()}
    value = rest.split(";", 1)[0]
    findings = []
    if "__host-" in name.lower():
        # the __Host- prefix is a promise: no Domain, Secure, Path=/ only
        if "domain" in attrs:
            findings.append("__Host- prefix with Domain= set: promise broken")
        if "secure" not in attrs:
            findings.append("__Host- prefix without Secure: promise broken")
    if "domain=corp.com" in header.lower():
        # bare-domain scope puts every subdomain inside the session perimeter
        findings.append("cookie scoped to bare domain: one dangling CNAME moves "
                        "the session edge to infrastructure you do not control")
    if "secure" not in attrs:
        findings.append("missing Secure")
    if "httponly" not in attrs:
        findings.append("missing HttpOnly (XSS reads the token directly)")
    if not any(a.startswith("samesite") for a in attrs):
        findings.append("missing SameSite (CSRF surface open)")
    print("cookie %s%s:" % (name, value[:0]), header)
    if findings:
        for f in findings:
            print("  - %s" % f)
    else:
        print("  - clean")
    return bool(findings)


def selftest():
    t_uuid4 = str(uuid.uuid4())
    t_seq = "48001"
    assert "no finding" in structure_verdict(t_uuid4)
    assert "flag" in structure_verdict(t_seq)
    assert "UUIDv1" in structure_verdict("3e25960a-1234-11ef-9265-0242ac120002")
    flags = sum(audit_cookie(h) for h in HEADERS)
    assert flags == 3, "expected 3 of 4 headers flagged, got %d" % flags
    print("\nselftest OK: UUIDv4 clean, sequential flagged, UUIDv1 MAC note, "
          "3 of 4 cookie headers flagged")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", help="text file: 'TOKEN <label> <value>' lines and raw Set-Cookie lines")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    if args.file:
        for line in open(args.file, encoding="ascii"):
            line = line.strip()
            if line.startswith("TOKEN "):
                _, label, tok = line.split(" ", 2)
                audit_token(tok, label)
            elif line.lower().startswith("set-cookie:"):
                audit_cookie(line.split(":", 1)[1].strip())
    else:
        audit_token(str(uuid.uuid4()), "uuid4-sample")
        audit_token("48001", "sequential-sample")
        for h in HEADERS:
            audit_cookie(h)


if __name__ == "__main__":
    sys.exit(main())
