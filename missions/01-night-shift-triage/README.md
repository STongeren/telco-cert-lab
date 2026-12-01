# Mission 1: Night shift triage

**07:00 handover.** The night shift left 16 alerts. The SOC is the front door: every alert gets a priority, and only a real emergency wakes up the CERT on-call.

## The idea

Priority is not a gut feeling. It comes from two questions:

- **Impact:** how bad is it if this host falls? Look the host up in `assets.csv`.
- **Urgency:** how sure are we that it is really happening? Look at `confidence`.

Multiply them. Example: a `medium` host (2) with a `likely` alert (2) scores 4, so it is P3.

| criticality | impact |   | confidence | urgency |
|---|---|---|---|---|
| crown | 4 | | confirmed | 3 |
| high | 3 | | likely | 2 |
| medium | 2 | | unverified | 1 |
| low | 1 | | | |

| score | priority | respond within |
|---|---|---|
| 9 or more | P1 | 15 min |
| 6 to 8 | P2 | 30 min |
| 3 to 5 | P3 | 60 min |
| 1 or 2 | P4 | next business day |

## Two house rules

1. **Duplicates.** Same rule on the same host within 10 minutes of the previous one is the same event. Drop it, it gets no priority of its own.
2. **Unknown host.** A host that is not in the inventory is treated as `crown` until someone proves otherwise. Unknown means unmanaged, and unmanaged is where attackers live.

## Data

- `data/alerts.csv`: the 16 alerts
- `data/assets.csv`: the asset inventory

Spreadsheet, Python, `awk`: anything goes.

## Check

```
python check.py 1
```

1. Which alerts are P1?
2. How many alerts did you drop as duplicates?
3. Which alert fired on a host that is not in the inventory?
4. Which P1 is on a crown jewel and needs the CERT on-call right now?
