# Scan outcomes

A scanner that examined the tree and found nothing reports `completed`. A scanner that never started reports `skipped`, with the reason it gave. A scanner whose process died reports `failed`. The three read nothing alike in the output.

Every outcome reaches the JSON document and the CLI table. One enumerator feeds both, so the two cannot disagree. A run where no scanner completed exits non-zero.
