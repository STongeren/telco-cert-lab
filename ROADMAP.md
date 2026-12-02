# Roadmap: from lab to exercise range

This lab is a proof of concept. The next step is an **exercise range** that a telco CERT or SOC can use to onboard new analysts: they practise real telco incidents on realistic synthetic data before they ever touch production data.

## Why synthetic data

Analysts at a telco work under strict confidentiality. New people cannot practise on live customer data, but they still need to learn what a SIM swap or a DDoS looks like in the logs. Synthetic data closes that gap: realistic enough to train on, and nothing sensitive ever leaves the building.

## What every scenario ships with

| Part | What it is |
|---|---|
| Synthetic data | Logs, mails and flows in the real formats, generated from a seed. Every run can produce new data, so an analyst can repeat a scenario and not just remember the answers. |
| Noise and decoys | Normal traffic and harmless events that look suspicious, because real data is messy. |
| Brief | One new idea explained with a small example first, then the data. |
| Checker | Answers checked automatically against hashes, with a hint after two wrong tries. |
| Trainer guide | Walkthrough, common mistakes, and discussion questions for the person running the session. |

## Candidate scenarios

The scenarios are picked together with the analysts who will use the range. They know which incidents they see most. Candidates that are typical for a telco:

| Scenario | What the analyst learns | In this lab |
|---|---|---|
| SIM swap by an insider | Pivot through CRM logs, spot an override pattern by one agent | mission 3 |
| DDoS on a customer | Recognise DNS amplification in flow data | mission 4 |
| Phishing in the provider's name | Read mail headers, decide abuse desk vs CERT | mission 2 |
| Customer account takeover | Link a new device, a changed email and a recent SIM change | partly, mission 3 |
| Toll fraud (Wangiri, IRSF) | Spot bursts of calls to premium international ranges | new |
| Route leak | Read a BGP alert and judge the impact on customers | alert in mission 1 |
| Signalling abuse (SS7) | Spot location queries that do not fit a roaming pattern | new |
| Compromised customer routers | Find routers that joined a botnet from flow data | new |

## Principles

- **No production data, ever.** Domains use `.example`, IPs come from the documentation ranges.
- **Real formats.** If an analyst learns to read it here, they can read it at work.
- **Reviewed by practitioners.** Each scenario is checked by an analyst who has handled the real thing.
- **Small and finished beats big and half done.** Four to six polished scenarios, not twenty rough ones.

## Possible extension

A hint coach that explains a technique when an analyst is stuck, without giving the answer away. Only where it fits the organisation's AI policy.
