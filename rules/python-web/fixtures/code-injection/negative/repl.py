CONSTANTS = {"answer": eval("6 * 7"), "greeting": eval("'hello'")}


def describe(name):
    return CONSTANTS.get(name, "unknown")
