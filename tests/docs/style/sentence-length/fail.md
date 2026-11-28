# Scan outcomes

Arniko records one outcome for each scanner it runs, and that record keeps the exit
code, the stderr tail, the elapsed time and the message the adapter itself wrote when it
stopped, so that a reader can tell a scanner that was never installed from a scanner that
ran and produced nothing at all.

A scanner that never started reports `skipped`. A scanner whose process died reports `failed`. The JSON document and the CLI table read the same enumerator.

A run where no scanner completed exits non-zero. The output names every scanner that was requested, and what happened to it.
