# Scan outcomes

Arniko records one outcome for each scanner it runs, and the record keeps the exit
code the adapter returned, the elapsed time and the message the adapter wrote. scanners
that never started appear as `skipped` with the reason the probe gave.

A run where no scanner completed exits non-zero and names every scanner it requested.
