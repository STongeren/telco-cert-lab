# Mission 5: Jump host forensics

**03:10.** Alerts A-102 and A-110 from mission 1: brute force on `jump-ops-01`, and later that same host talks to a known C2 server. A jump host is the door ops engineers use to reach the network, so this one goes to the CERT. You get a copy of the logs.

## The idea

**auth.log** records every SSH login. Two lines matter most:

```
Failed password for root from 198.51.100.9 ...    a guess that failed
Accepted password for anne from 198.51.100.9 ...  a guess that worked
```

The internet is full of bots that guess passwords all day. Many failures alone is noise. **Failures followed by a success from the same IP** is an incident.

**Persistence** is how an attacker makes sure they can come back after a reboot or a password change. Two classics on Linux:

- a **cron job** that runs their command every few minutes
- their own SSH key added to the account's `authorized_keys`

Attackers often hide the cron command in **base64**. Decode it:

```
echo aGVsbG8= | base64 -d          -> hello
```

## Data

- `data/auth.log`
- `data/svc_backup.bash_history`: commands typed in the hacked account
- `data/crontab_svc_backup.txt`

## Check

```
python check.py 5
```

1. Which IP got in?
2. Which account was taken over?
3. Time of the first successful password login?
4. Which domain does the cron job call home to?
5. Which second foothold did the attacker add besides cron?
