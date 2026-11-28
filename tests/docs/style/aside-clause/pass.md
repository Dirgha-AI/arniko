# A skipped adapter

An adapter reports `skipped` when its binary is absent from `PATH`. The reason field names the binary that was missing.

An adapter also reports `skipped` when its licence forbids the deployment the run declares. Bearer CLI is Elastic License 2.0, and the hosted mode does not run it. The reason names the licence.

A skipped adapter still appears in the coverage view. The row records the outcome and the reason, so a reader can see that the run asked for the scanner and did not get it.
