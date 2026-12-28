# Detection methodology

## 1. Findings

Each check creates a finding with a code, an explanation, the evidence and a strength.

| Strength | Meaning | Examples |
| --- | --- | --- |
| Weak | Common in genuine mail. Useful only as support | No DKIM signature, short link, urgent wording |
| Moderate | Unusual in genuine mail | SPF fail, reply-to mismatch, new domain, macro file |
| Strong | Rarely innocent | Look-alike domain, double extension, known-bad hash |

The points for each finding are in [`config/scoring.yaml`](../config/scoring.yaml).

## 2. Scoring

1. **Remove duplicates.** A fact counts once, even if two modules or several links report it.
2. **Add the points** for each source: headers, sender, links, domains, attachments, intelligence and wording. Each source has a maximum.
3. **Add correlation points** for facts that mean more together, such as a payment change with diverted replies.
4. **Reduce** the score for a known sender that passed DMARC, unless there is a strong finding. Compromised accounts pass DMARC too.
5. **Apply the limits** below, then keep the total between 0 and 100.

| Limit | Effect |
| --- | --- |
| Only one weak finding | 14 points at most |
| Evidence from one source only | 40 points at most |
| Fewer than two sources with moderate or strong evidence | Cannot be phishing |
| Two strong findings from one source, plus any support from another source | May be phishing |
| Any strong finding, or a malicious intelligence match of medium or high confidence | At least suspicious |

| Score | Verdict | Severity |
| --- | --- | --- |
| 75 to 100 | Phishing | Critical |
| 50 to 74 | Phishing | High |
| 25 to 49 | Suspicious | Medium |
| 10 to 24 | Legitimate or spam | Low |
| 0 to 9 | Legitimate or spam | Informational |

Mail with a low score is called spam when it has bulk-mail wording. Bulk mail from a poor-reputation sender is also called spam when nothing points to phishing.
If a user gives away credentials, the incident severity goes up one level.

**Confidence** combines the distance from the nearest threshold, the number of supporting sources and how much evidence was available.
It is a heuristic, not a probability. In this lab, verdicts with confidence of 80 or more were all correct (56 of 56), and those below 60 were correct about half the time (9 of 17).

## 3. Tuning

The 136 labelled emails were split into development and holdout sets. Scoring was changed using development results only, then committed.
The holdout set was scored for the first time after that commit (`bfdaf7e`).

| Problem seen in development results | Change |
| --- | --- |
| Clear impersonation stopped at "suspicious" | Phishing threshold 60 to 50, suspicious 30 to 25, and a higher maximum for sender evidence |
| A program posing as a PDF could not reach "phishing" | Two strong findings may count when another source supports them |
| New domains asking for passwords scored too low | Correlation points for this and three other known patterns |
| Genuine mailing-list mail looked spoofed | 60% discount on the checks that mailing lists break |
| A link to a listed malicious site was called legitimate | Strong evidence and malicious matches now always reach an analyst |
| Pharmacy spam was called suspicious | Bulk mail with no phishing evidence is called spam |

Phishing recall on the holdout set rose from 0.44 to 0.75. The cost was one suspicious email called phishing, which lowered precision from 1.00 to 0.92.

## 4. Known weaknesses

These holdout mistakes were left in place. Fixing them against the same emails would make the results look better than they are.

| Weakness | Example | Possible improvement |
| --- | --- | --- |
| Callback scams have no link or file | EML-084 | Detect phone-based lures and unexpected renewals |
| Reply-chain hijack from a genuine account | EML-030 | Compare with the sender's normal behaviour. Inspect archives in a sandbox |
| Compromised supplier with one bad link | EML-063 | Marked suspicious, so an analyst still sees it. Treat a high-confidence match as closer to proof |
| Program with a hidden reversed name | EML-015 | Marked suspicious. Block these file types at the gateway |
| Executives using personal accounts | FPS-013, FPS-021 | Keep a list of confirmed personal addresses |
| Genuine mailing-list posts | FPS-026, FPS-034 | Check ARC results from trusted list servers |
