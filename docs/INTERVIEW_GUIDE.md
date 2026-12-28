# Interview guide

## In 60 seconds

> "I built a lab that investigates reported phishing emails the way a Tier 1 analyst would. It checks the headers, sender, links, attachments and threat
> intelligence, and combines the evidence into a score. It then records a timeline, decides whether to escalate, and writes the incident report.
> The rule I care about most is that one weak signal is never enough to call something phishing.
> I tuned it on one set of synthetic emails and tested it on another. It caught 12 of 16 phishing emails, with one wrong phishing verdict in 65.
> The ones it missed taught me the most, because they came from genuine compromised accounts or had no link at all."

## Likely questions

**Walk me through a phishing investigation.**
Use the Microsoft 365 case. Start with what the user did, because that decides the urgency. Then cover headers, link, attachment and intelligence, and finish with the decision: the user clicked, so it goes to Tier 2.

**What is the difference between SPF, DKIM and DMARC?**
SPF says which servers may send for a domain. DKIM signs the message so that changes can be detected. DMARC checks that one of them passes *and* matches the visible From domain, and tells the receiver what to do if not.

**Can phishing pass all three?**
Yes. An attacker can authenticate a look-alike domain or use a compromised account. A pass proves which domain sent the message, not that it is honest.

**How did you handle false positives?**
I wrote 52 genuine emails that look risky, such as real password notices, mailing-list posts and macro files from Finance. None was called phishing and five were sent for review.

**Why is recall only 0.75?**
Two of the four misses were still marked suspicious, so an analyst would see them. The other two were a callback scam and a hijacked reply chain, which leave little evidence in the headers. I left them in place, because tuning on the test emails would make the result meaningless.

**Precision or recall: which matters more?**
It depends on the cost. A missed phish can lead to a breach, but too many false alarms bury the team. That is why there is a "suspicious" verdict for a person to review.

**What would you do next?**
Test on data that I did not write, add sender behaviour, and send alerts to Sentinel or Splunk.

**How did you build it?**
Be open that you used an AI coding assistant. Then show that you understand it: explain the scoring rules, a bug that was found, and a limitation.

## Prepare before the interview

1. Run the dashboard and open INC-2026-9001. Explain each finding without reading the screen.
2. Read one raw header block in the evidence viewer and say what each line means.
3. Pick one missed email from the Detection quality page and explain why it was missed.
4. Open `config/scoring.yaml` and defend two of the point values.
