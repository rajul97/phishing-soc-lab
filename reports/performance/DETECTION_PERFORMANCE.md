# Detection performance

Computed from engine predictions on synthetic data. Not an estimate of real-world performance.

`dev` was used for tuning. `holdout` was scored for the first time after the scoring was frozen and committed.
Both splits were written by the same author, so the holdout result is still likely to be optimistic.

## Baseline and tuned scoring

| Data | Scoring | n | Precision | Recall | F1 | Accuracy | FPR | TP | FP | FN | TN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Phishing verdict** | | | | | | | | | | | |
| combined/dev | baseline | 71 | 1.000 | 0.450 | 0.621 | 0.845 | 0.000 | 9 | 0 | 11 | 51 |
| combined/dev | tuned | 71 | 1.000 | 0.850 | 0.919 | 0.958 | 0.000 | 17 | 0 | 3 | 51 |
| combined/holdout | baseline | 65 | 1.000 | 0.438 | 0.609 | 0.862 | 0.000 | 7 | 0 | 9 | 49 |
| combined/holdout | tuned | 65 | 0.923 | 0.750 | 0.828 | 0.923 | 0.020 | 12 | 1 | 4 | 48 |
| **Flagged for an analyst (phishing or suspicious)** | | | | | | | | | | | |
| combined/dev | baseline | 71 | 0.885 | 0.821 | 0.852 | 0.887 | 0.070 | 23 | 3 | 5 | 40 |
| combined/dev | tuned | 71 | 0.900 | 0.964 | 0.931 | 0.944 | 0.070 | 27 | 3 | 1 | 40 |
| combined/holdout | baseline | 65 | 0.889 | 0.696 | 0.780 | 0.862 | 0.048 | 16 | 2 | 7 | 40 |
| combined/holdout | tuned | 65 | 0.905 | 0.826 | 0.864 | 0.908 | 0.048 | 19 | 2 | 4 | 40 |

## False-positive dataset (tuned scoring)

| Split | Benign emails | Called phishing | Sent for review | Left alone |
| --- | --- | --- | --- | --- |
| dev | 26 | 0 | 3 | 23 |
| holdout | 26 | 0 | 2 | 24 |

## Confusion matrix: holdout, tuned (four-class accuracy 0.846)

| True label | Predicted phishing | Predicted suspicious | Predicted spam | Predicted legitimate |
| --- | --- | --- | --- | --- |
| phishing | 12 | 2 | 0 | 2 |
| suspicious | 1 | 4 | 0 | 2 |
| spam | 0 | 0 | 5 | 1 |
| legitimate | 0 | 2 | 0 | 34 |

## Confusion matrix: dev, tuned (four-class accuracy 0.901)

| True label | Predicted phishing | Predicted suspicious | Predicted spam | Predicted legitimate |
| --- | --- | --- | --- | --- |
| phishing | 17 | 3 | 0 | 0 |
| suspicious | 0 | 7 | 0 | 1 |
| spam | 0 | 0 | 7 | 0 |
| legitimate | 0 | 3 | 0 | 33 |

## Is the confidence score useful?

| Confidence | Emails | Correct | Share correct |
| --- | --- | --- | --- |
| 0-59 | 17 | 9 | 0.53 |
| 60-69 | 33 | 27 | 0.82 |
| 70-79 | 30 | 27 | 0.90 |
| 80-100 | 56 | 56 | 1.00 |

## Every error with tuned scoring

| Record | Split | Scenario | True | Predicted | Score | Why it was hard |
| --- | --- | --- | --- | --- | --- | --- |
| EML-007 | dev | reply_elsewhere | suspicious | legitimate | 23 | Business replies to webmail; needs a call back |
| EML-039 | dev | qr_benefits | phishing | suspicious | 46 | Six-day-old domain aimed at staff |
| EML-046 | dev | quiet_compromised_account | phishing | suspicious | 25 | Real contact's account; the only clue is the link |
| EML-060 | dev | parcel_fee | phishing | suspicious | 40 | New look-alike domain, not yet listed |
| EML-015 | holdout | rtlo_cv | phishing | suspicious | 43 | Hidden reversed file name |
| EML-030 | holdout | thread_hijack | phishing | legitimate | 18 | Reply-chain hijack from a genuine account: little evidence |
| EML-034 | holdout | benefits_info | suspicious | legitimate | 14 | Six-day-old domain, no request for data |
| EML-054 | holdout | partner_reply_elsewhere | suspicious | phishing | 53 | Needs a call back to a known number |
| EML-058 | holdout | conference_blast | spam | legitimate | 18 | Bulk invitation without classic spam words |
| EML-063 | holdout | supplier_hijack_link | phishing | suspicious | 42 | Approved supplier's account was taken over |
| EML-080 | holdout | voicemail_link | suspicious | legitimate | 13 | Young domain asks for a sign-in |
| EML-084 | holdout | plain_callback | phishing | legitimate | 7 | Callback scam with no link or file: hard to detect from metadata |
| FPS-013 | dev | personal_exec | legitimate | suspicious | 27 | A director's genuine personal account |
| FPS-028 | dev | marketing_agency_brand | legitimate | suspicious | 25 | Approved supplier uses a brand name in its display name |
| FPS-034 | dev | list_with_link | legitimate | suspicious | 26 | List post from a young personal site |
| FPS-021 | holdout | colleague_external | legitimate | suspicious | 27 | Real manager on a personal account |
| FPS-026 | holdout | list_exec_post | legitimate | suspicious | 45 | Director posts to a hobby list |
