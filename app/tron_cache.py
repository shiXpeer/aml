"""Shared cache/single flight for safe public TRON reads. Broadcasts never enter it."""
import hashlib
import json
import threading
import time

_redis = None
_local = {}
_locks = [threading.Lock() for _ in range(64)]


def configure(client):
    global _redis
    _redis = client


def cached(namespace, payload, ttl, load):
    key = 'tron:read:' + hashlib.sha256((namespace + json.dumps(payload, sort_keys=True, separators=(',', ':'))).encode()).hexdigest()
    def read():
        if _redis is not None:
            raw = _redis.get(key)
            return json.loads(raw) if raw else None
        value = _local.get(key)
        return value[1] if value and value[0] > time.monotonic() else None
    with _locks[int(key[-2:], 16) % len(_locks)]:
        try: value = read()
        except Exception: value = None
        if value is not None: return value
        token = None
        # Cross-process single flight. The loader has bounded provider timeouts.
        if _redis is not None:
            import uuid
            token = str(uuid.uuid4())
            deadline = time.monotonic()+25
            while not _redis.set(key+':lock', token, nx=True, ex=90):
                value = read()
                if value is not None: return value
                if time.monotonic() >= deadline:
                    from app.providers import ProviderUnavailable
                    raise ProviderUnavailable('A shared chain read is still running')
                time.sleep(.1)
        try:
            value = load()
            # Empty transaction/failed responses are never promoted to cache hits.
            if value and not (isinstance(value, dict) and any(k in value for k in ('Error', 'error'))):
                raw = json.dumps(value, separators=(',', ':'))
                if _redis is not None: _redis.set(key, raw, ex=ttl)
                else:
                    if len(_local) >= 4096: _local.clear()
                    _local[key] = (time.monotonic()+ttl, json.loads(raw))
            return value
        finally:
            if token:
                _redis.eval("if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end return 0", 1, key+':lock', token)
