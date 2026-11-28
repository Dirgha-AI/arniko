import yaml

# pickle was removed from this service: untrusted documents are parsed with the
# safe loader, which builds plain data and runs no constructor.
def load_defaults(path):
    with open(path) as handle:
        return yaml.safe_load(handle)
