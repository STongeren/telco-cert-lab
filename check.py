"""Check your answers for a mission.

    python check.py 1          answer the questions of mission 1
    python check.py 6 --share my-share.json
                               also check the IOC share file of mission 6
    python check.py status     show your progress

Answers are compared against salted hashes, so the real answers are not in
this repo. Your progress is kept in .progress.json next to this file.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SALT = "telco-cert-lab:v1"
ANSWERS = json.loads((ROOT / "tools" / "answers.json").read_text(encoding="utf-8"))
PROGRESS = ROOT / ".progress.json"
# Our internal ranges and our customer pool: never in a share.
OWN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24")]
NAMES = {
    "1": "Night shift triage",
    "2": "Phish in our name",
    "3": "SIM swap",
    "4": "DDoS on a customer",
    "5": "Jump host forensics",
    "6": "Report and share",
}


def normalize(value: str, kind: str) -> str:
    value = value.replace("﻿", "").strip().lower().replace(" ", "")
    if kind == "list":
        return ",".join(sorted(p for p in value.split(",") if p))
    return value


def is_right(key: str, value: str) -> bool:
    spec = ANSWERS[key]
    h = hashlib.sha256(f"{SALT}:{key}:{normalize(value, spec['kind'])}".encode()).hexdigest()
    return h == spec["hash"]


def load() -> dict:
    return json.loads(PROGRESS.read_text()) if PROGRESS.exists() else {}


def save(p: dict) -> None:
    PROGRESS.write_text(json.dumps(p, indent=2))


def status() -> None:
    p = load()
    total = len(ANSWERS)
    done = sum(1 for k in ANSWERS if p.get(k))
    print(f"\n  telco-cert-lab   {done}/{total} answers\n")
    for m, name in NAMES.items():
        keys = [k for k in ANSWERS if k.startswith(m + ".")]
        got = sum(1 for k in keys if p.get(k))
        bar = "#" * got + "." * (len(keys) - got)
        print(f"  {m}  {name:<22} [{bar}]")
    print()


def check_share(path: Path) -> bool:
    """Mission 6 deliverable: a small IOC share file you could send to a partner CERT."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"  cannot read {path}: {e}")
        return False
    ok = True

    def need(cond: bool, msg: str) -> None:
        nonlocal ok
        print(f"  {'ok  ' if cond else 'FIX '} {msg}")
        ok = ok and bool(cond)

    tlp = str(data.get("tlp", "")).upper()
    need(tlp in {"TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN"}, "tlp is set to a level you may share with a partner CERT")
    iocs = data.get("iocs", [])
    need(isinstance(iocs, list) and iocs, "iocs is a non-empty list")
    values = {str(i.get("value", "")).lower(): str(i.get("type", "")).lower() for i in iocs if isinstance(i, dict)}
    # Stored as hashes so the file does not give away mission 2 and 5.
    expected = (
        ("63e456fc", "ip", "the attacker IP from mission 5"),
        ("1ff731be", "domain", "the C2 domain from mission 5"),
        ("62ddcc46", "domain", "the password-collecting host from mission 2"),
    )
    have = {hashlib.sha256(v.encode()).hexdigest()[:8]: t for v, t in values.items()}
    for h, t, label in expected:
        need(have.get(h) == t, f"contains {label}, with type '{t}'")
    leaked = []
    for v in values:
        try:
            if any(ipaddress.ip_address(v) in n for n in OWN_NETS):
                leaked.append(v)
        except ValueError:
            if v == "nkt.example" or v.endswith(".nkt.example"):
                leaked.append(v)
    need(not leaked, "no internal IPs or own hostnames leak out" + (f" (found {', '.join(leaked)})" if leaked else ""))
    need(all(isinstance(i, dict) and i.get("comment") for i in iocs), "every IOC has a short comment")
    return ok


def run(mission: str, share: Path | None) -> None:
    keys = [k for k in ANSWERS if k.startswith(mission + ".")]
    if not keys:
        print(f"no mission {mission}. Try 1-6 or 'status'.")
        return
    p = load()
    print(f"\n  Mission {mission}: {NAMES[mission]}\n")
    for k in keys:
        spec = ANSWERS[k]
        if p.get(k):
            print(f"  [done] {spec['prompt']}")
            continue
        tries = 0
        while True:
            try:
                value = input(f"  {spec['prompt']}\n  > ")
            except (EOFError, KeyboardInterrupt):
                print()
                save(p)
                return
            if not value.strip():
                print("  skipped\n")
                break
            if is_right(k, value):
                p[k] = True
                save(p)
                print("  correct\n")
                break
            tries += 1
            msg = "  not yet"
            if tries >= 2 and spec.get("hint"):
                msg += f"   hint: {spec['hint']}"
            print(msg + "\n")
    if mission == "6" and share:
        print("  IOC share file")
        if check_share(share):
            p["6.share"] = True
            save(p)
            print("  share file accepted\n")
    status()


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] in {"-h", "--help"}:
        print(__doc__)
        return
    if args[0] == "status":
        status()
        return
    share = None
    if "--share" in args:
        share = Path(args[args.index("--share") + 1])
    run(args[0], share)


if __name__ == "__main__":
    main()
