# telco-cert-lab

[Nederlands, in gewone woorden](LEESMIJ.md)

Six hands-on missions that follow one night at the CERT of a Dutch telco: from the first alert at the SOC to the report to the government.

![flow](docs/flow.svg)

I built this to practise for a talk with a telecom CERT. The work is modelled on what a telco CERT publicly says it does in its [RFC 2350](https://www.rfc-editor.org/rfc/rfc2350) profile: the 24/7 SOC triages everything, the CERT on-call takes the emergencies, and the CERT coordinates, does forensics and shares threat intel. The telco threats are the real ones: SIM swaps, DNS amplification, phishing in the company's name.

**NKT is fictional.** All data is generated. Domains use `.example`, and IPs come from the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). No real company, customer or system is in here.

## Missions

| # | Mission | Skill | Data |
|---|---|---|---|
| 1 | [Night shift triage](missions/01-night-shift-triage) | priority from impact and urgency, dedup, asset lookup | alerts, inventory |
| 2 | [Phish in our name](missions/02-phish-in-our-name) | mail headers, base64, URL decoding, abuse vs CERT | `.eml` |
| 3 | [SIM swap](missions/03-sim-swap) | pivoting through CRM logs, insider pattern | CRM, portal logins |
| 4 | [DDoS on a customer](missions/04-ddos-on-a-customer) | spotting amplification in flow data | NetFlow |
| 5 | [Jump host forensics](missions/05-jump-host-forensics) | SSH brute force to success, Linux persistence | `auth.log`, history, cron |
| 6 | [Report and share](missions/06-report-and-share) | NIS2 / Cbw deadlines, TLP, IOC sharing | your own JSON |

Each mission explains its one new idea with a small example first, then hands you the data.

## Play

Needs Python 3.9 or newer, nothing else.

```
git clone https://github.com/STongeren/telco-cert-lab
cd telco-cert-lab
python check.py 1
python check.py status
```

Answers are checked against salted hashes, so the repo does not give them away. After two wrong tries you get a hint.

## Where this is going

This lab is a proof of concept for an exercise range that a telco CERT can use to onboard new analysts. See the [roadmap](ROADMAP.md).

## Rebuild the data

All data comes from one seeded script, so it is the same on every machine:

```
python tools/generate.py
```

## License

MIT
