# Phishing investigation playbook

For Tier 1 analysts. The lab automates these steps, but each one can be done by hand.

## Safety first

- Never click a link or open an attachment on your own device.
- Never reply to the sender or use contact details from the message.
- Defang indicators before sharing them: `hxxps://site[.]example`.
- Do not upload private files to public scanners. Search by hash instead.

## Steps

| Stage | Do this | Ask |
| --- | --- | --- |
| 1. Alert received | Open a case and record the source and time | Who reported it? |
| 2. Initial triage | Ask what the user did | Did they click, open, reply or enter a password? |
| 3. Email analysis | Save the original message with its headers | What does it want the reader to do? |
| 4. Headers | Check SPF, DKIM, DMARC, From, Reply-To and Return-Path | Is the sender who they claim to be? |
| 5. Links | Read the real destination from right to left. Check domain age and reputation | Does the text match the destination? |
| 6. Attachments | Check the last extension, file type and hash | Could this file run code? |
| 7. IOC correlation | Look up every indicator. Search for other recipients | Have we seen this before? |
| 8. Evidence | Save, number and hash each item | Could another analyst repeat this? |
| 9. Risk assessment | Weigh the evidence together | Do two independent sources agree? |
| 10. Escalation | Use the table below | Who needs to act now? |
| 11. Closure | Record the reason and tell the reporter | What should we improve? |

## Decision table

| Verdict | User action | Asset | Decision |
| --- | --- | --- | --- |
| Phishing | Any interaction | Any | **Escalate to Tier 2** |
| Phishing | None | Critical | **Escalate to Tier 2** |
| Phishing | None | Standard | Contain and close as true positive |
| Suspicious | Any | Any | Hold the message and verify the sender through a known contact |
| Spam or legitimate | Any | Any | Close as false positive and thank the reporter |

## Containment

| Situation | Action |
| --- | --- |
| Any confirmed phishing | Remove it from all mailboxes. Block the sender and confirmed indicators |
| Link clicked | Check proxy and DNS logs. Reset the password, revoke sessions and review sign-ins |
| Credentials entered | All of the above, plus check MFA methods, mailbox rules and app consents |
| Attachment opened | Isolate the device. Search other endpoints for the hash |
| Payment requested | Tell Finance at once. Confirm details by phoning a known number |

## Common traps

- **A DMARC pass does not mean safe.** Attackers can authenticate their own domain or use a compromised account.
- **An SPF fail does not mean malicious.** Forwarding and mailing lists often cause it. Look for a second signal.
- **Unknown reputation is not good reputation.** New attack domains have no history.
- **Do not block shared services** such as a mail platform or link shortener because of one message.
