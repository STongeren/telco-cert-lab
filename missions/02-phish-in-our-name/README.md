# Mission 2: Phish in our name

**03:30.** Alert A-112 from mission 1: an employee clicked a link. The mail is in `data/reported.eml`.

## The idea

**Received headers are a stack.** Every mail server puts its own line on top. So you read them bottom-up, and the first line that one of *our* servers wrote tells you who handed the mail to us. Everything below that line was written by the sender and can be faked.

```
Received: from our-mx (10.0.0.5) by our-store ...        <- ours
Received: from evil.example (203.0.113.9) by our-mx ...  <- ours: 203.0.113.9 gave it to us
Received: from [10.9.9.9] by evil.example ...            <- written by the sender, trust nothing
```

**Bodies are often encoded.** `Content-Transfer-Encoding: base64` means the HTML is base64. Decode it:

```
python -c "import base64,sys; print(base64.b64decode(sys.stdin.read()).decode())" < body.txt
```

**Links hide behind redirects.** `https://click.example/r?u=https%3A%2F%2Fevil.example%2F` sends you to `https://evil.example/`. `%3A` is `:` and `%2F` is `/`. `urllib.parse.unquote` decodes it.

**Abuse desk or CERT?** At a telco these are two different teams.
- Phishing sent *to customers* in the company's name goes to the **abuse** desk: take the site down, warn customers.
- An attack *on the company itself*, like stealing employee logins, is a security incident for the **CERT**.

## Check

```
python check.py 2
```

1. Which IP handed the mail to our gateway?
2. Which host collects the password?
3. What did DMARC say?
4. Who owns this case: abuse or cert?
