"""SANC-342 / #66 loader true positive, preserved as a fixture.

The 101-repository fleet study recorded one genuine true positive removed by the
reachability change: `langchain_core.load.load` in promptise-com/Foundry. The
bare `load(...)` sink was removed with the receiver-ancestry correction, and
this dotted callee is not in the Python deserialization sink table, so the
finding is not reported today. The fixture keeps the exact pre shape so the
reachability correction can re-include it without losing the identity.
"""

import langchain_core.load


def load_document(payload: str):
    return langchain_core.load.load(payload)
