# Mission 4: DDoS on a customer

**01:05.** Alert A-104 from mission 1: the IDS sees DNS amplification. A customer's line is full, and if it goes on, the shared network around it suffers too. You have 30 minutes of flow data.

## The idea

**Amplification:** the attacker sends a tiny DNS question to thousands of open DNS servers, but fakes the sender address to be the victim. Every server sends a big answer to the victim. Small question in, huge answer out.

How to tell it apart from normal DNS:

```
normal question   customer:51000 -> resolver:53     80 bytes
normal answer     resolver:53    -> customer:51000  200 bytes
amplification     stranger:53    -> customer:any    3 MB, from hundreds of strangers
```

The give-away is the **source port 53 from many outside addresses** to one customer, not the total bytes. A big download from a CDN also has many bytes, but from one source.

**Flow data** is a summary per connection: who, to whom, which ports, how many bytes. No content.

## Data

- `data/netflow.csv`, one row per flow. Customer addresses are in `192.0.2.0/24`, our resolver is `10.53.0.1`.

A start in Python:

```python
import csv, collections
flows = list(csv.DictReader(open("data/netflow.csv")))
by_dst = collections.Counter(f["dst_ip"] for f in flows)
print(by_dst.most_common(5))
```

## Check

```
python check.py 4
```

1. Which customer IP is under attack?
2. Which protocol and source port do the attackers abuse? (`proto/port`)
3. How many unique reflectors take part?
4. Which reflector sent the most bytes to the victim?
