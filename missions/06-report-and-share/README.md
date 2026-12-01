# Mission 6: Report and share

**Saturday 14 November 2026, 03:12 CET.** The CERT confirms: the jump host from mission 5 is compromised, and the phishing from mission 2 was part of the same attack. This is a significant incident. The clock starts now.

## The idea: report to the government

Since 15 August 2026 the Dutch **Cyberbeveiligingswet** (Cbw, the Dutch NIS2 law) applies. A telco is an essential entity. For a significant incident, NIS2 article 23 sets three deadlines, counted from the moment you **become aware**:

| step | deadline |
|---|---|
| early warning | within 24 hours |
| incident notification | within 72 hours |
| final report | within one month after the incident notification |

Write deadlines in UTC so nobody gets confused by time zones. CET in November is UTC+1, so 03:12 CET is 02:12 UTC.

## The idea: share with other CERTs

CERTs warn each other. A partner can only block what you share, so you send the **IOCs**: the attacker's IPs and domains. Two rules:

- **Label it with TLP.** `TLP:AMBER` means the receiving team may use it inside its own organisation and with its clients when needed. `TLP:CLEAR` is public.
- **Share theirs, never yours.** Internal IPs (`10.x`) and our own hostnames (`*.nkt.example`) tell the outside world how our network looks. Customer IPs (`192.0.2.x`) are personal data. All of that stays home.

## Task

1. Answer the deadline questions.
2. Copy `share-template.json` to `my-share.json` and fill it with the IOCs from missions 2 and 5.

## Check

```
python check.py 6 --share missions/06-report-and-share/my-share.json
```
