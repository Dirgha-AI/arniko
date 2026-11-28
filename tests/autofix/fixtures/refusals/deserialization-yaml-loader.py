import yaml


def load_settings(raw):
    return yaml.load(raw, Loader=yaml.SafeLoader)
