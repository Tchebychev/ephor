import json
import pickle
import yaml


def load_pickle_unsafe(payload):
    # ruleid: sast.py.unsafe-deserialization
    return pickle.loads(payload)


def load_yaml_unsafe(raw_yaml):
    # ruleid: sast.py.unsafe-deserialization
    return yaml.load(raw_yaml, Loader=yaml.UnsafeLoader)


def load_yaml_default_unsafe(raw_yaml):
    # ruleid: sast.py.unsafe-deserialization
    return yaml.load(raw_yaml)


def load_yaml_safe(raw_yaml):
    # ok: sast.py.unsafe-deserialization
    return yaml.safe_load(raw_yaml)


def load_yaml_safe_loader(raw_yaml):
    # ok: sast.py.unsafe-deserialization
    return yaml.load(raw_yaml, Loader=yaml.SafeLoader)


def load_json_safe(payload):
    # ok: sast.py.unsafe-deserialization
    return json.loads(payload)
