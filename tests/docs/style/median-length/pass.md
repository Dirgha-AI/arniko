# The scan path

The orchestrator starts one process per adapter. A crash in one scanner cannot stop the rest of the run.

An adapter declares its version and the flags it accepts. The orchestrator refuses an adapter whose declared version it does not know.

A finding carries its rule identifier and the line that matched. It also carries the evidence behind its state.

The graph indexes calls across the tree. A finding with no recorded path stays `unknown`.

The risk score multiplies four factors. The output prints each factor beside the total.

Policy rules suppress a finding or raise it. The document records which rule fired.

Every requested scanner appears in the output. The row names the outcome the run recorded for it.
