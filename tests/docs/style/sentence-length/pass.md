# Scan outcomes

Arniko records one outcome for each scanner it runs.

A scanner that examined the tree and found nothing reports `completed`. A scanner that never started reports `skipped`, with the reason the adapter gave. A scanner whose process died reports `failed`. The three read nothing alike in the output.

Every outcome reaches the JSON document and the CLI table. One enumerator feeds both, so the two cannot disagree.

A run where no scanner completed exits non-zero. The output names the scanners that were requested and what happened to each one. A broken environment then reads as a broken environment, not as a clean tree.

The exit code carries the same verdict as the document. `arniko scan` returns 0 only when at least one scanner completed and no finding holds the state `exploitable`. A caller can branch on the code without parsing the output.
