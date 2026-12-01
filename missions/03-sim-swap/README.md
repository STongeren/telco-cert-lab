# Mission 3: SIM swap

**09:10.** A customer calls their bank: someone emptied their account overnight. Their phone lost signal at 23:40. Their number is `+31612345678`. Alert A-105 from mission 1 is about the same thing.

## The idea

With a **SIM swap**, the attacker gets the victim's phone number moved to a new SIM card. From then on, every SMS code goes to the attacker. That breaks any 2FA that uses SMS.

At a telco, a SIM swap is done by a store or call centre agent. The agent should check who the customer is first. The CRM logs which check was done:

| verification | meaning |
|---|---|
| `id_document` | passport or ID card shown |
| `sms_code` | code sent to the old SIM |
| `security_question` | customer answered a question |
| `override` | agent skipped the check |

An override now and then happens: a manager approves one in the daytime. A string of overrides from one agent late at night is something else: a bribed insider, or an agent who got socially engineered.

**Pivoting** is the main skill here: start from one fact (the victim's number), find the row about it, then use a value in that row (the agent) to find more rows.

## Data

- `data/crm_events.csv`: everything agents did in the CRM over two days
- `data/portal_logins.csv`: logins to the customer portal

## Check

```
python check.py 3
```

1. Which agent swapped the victim's SIM?
2. How many SIM swaps with override did that agent do in the 24 hours up to the victim's swap?
3. How many whole minutes passed between the SIM swap and the first successful login from the new device?
4. Which store should be visited first?
