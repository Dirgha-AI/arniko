# The scan path

The orchestrator starts one process per adapter, so a crash inside any single scanner cannot take down the rest of the run while it is still working through the queue.

An adapter declares the version it implements and the flags it accepts, and the orchestrator refuses an adapter whose declared version it does not recognise at startup.

A finding carries the identifier of the rule that matched, the file and the line, and the evidence that decided which state the finding holds in the document.

The graph indexes function calls across the tree, which is how a finding gets traced back to a route handler or to a command the build invokes.

Reachability is a state with a path attached to it, and a finding without a recorded path stays unknown rather than reachable from some route.

The risk score multiplies severity by reachability, by exposure, by exploitability and by the value of the asset that the finding sits on.

Policy rules suppress a finding or raise its severity, and the document records which rule fired and the reason that the rule gave for it.

The scan writes SARIF, the native JSON document and the CLI table from one in-memory model, so the three projections cannot drift apart.

Every scanner that was requested appears in the output with the outcome that the orchestrator recorded for it while the scan was running.

A run where no scanner completed exits non-zero and says so in the output, which keeps a broken environment from reading as a clean tree.

The database stores one scan row per run and one finding row per result, and the dashboard reads both through a single query layer.
