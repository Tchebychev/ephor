import hashlib


def hash_md5_unsafe(data):
    # ruleid: sast.py.weak-hash
    return hashlib.md5(data).hexdigest()


def hash_sha1_unsafe(data):
    # ruleid: sast.py.weak-hash
    return hashlib.sha1(data).hexdigest()


def hash_sha256_safe(data):
    # ok: sast.py.weak-hash
    return hashlib.sha256(data).hexdigest()


def hash_non_security_safe(data):
    # ok: sast.py.weak-hash
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
