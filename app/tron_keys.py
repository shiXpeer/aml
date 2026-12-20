"""Server-only TronGrid key failover. Exhaustion survives process restarts."""
from __future__ import annotations
import hashlib
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit
from app.providers import ProviderRateLimit, ProviderUnavailable

_pool = None
PACE_WINDOW_SECONDS = 1.5


def configure(redis, settings):
    global _pool
    # Older public-site images share this transport too. Read the same env
    # settings when their Settings class predates quota fields.
    import os, json
    def value(name, env, default, cast):
        return getattr(settings,name) if hasattr(settings,name) else cast(os.environ.get(env,default))
    budgets=value('trongrid_daily_credits_by_key','TRONGRID_DAILY_CREDITS_BY_KEY','{}',json.loads)
    if not hasattr(settings,'trongrid_daily_credits_by_key') and redis is not None:
        budgets=json.loads(redis.get('trongrid:shared:daily_budgets') or '{}')
    _pool = KeyPool(redis,
        value('trongrid_extra_keys_file','TRONGRID_EXTRA_KEYS_FILE','',str),
        production=settings.production,
        credit_rate=value('trongrid_credits_per_second','TRONGRID_CREDITS_PER_SECOND',300,int),
        request_rate=value('trongrid_requests_per_second','TRONGRID_REQUESTS_PER_SECOND',1,int),
        primary_budget=value('trongrid_primary_daily_credits','TRONGRID_PRIMARY_DAILY_CREDITS',2000000,int),
        extra_budget=value('trongrid_extra_daily_credits','TRONGRID_EXTRA_DAILY_CREDITS',2000000,int),
        reserve=value('trongrid_reserve_fraction','TRONGRID_RESERVE_FRACTION',.1,float),
        daily_budgets=budgets,
    ) if settings.provider_mode == "trongrid" else None



def pool_for(url):
    host=urlsplit(url).hostname or ''
    if host=='api.trongrid.io':return _pool
    if host=='nile.trongrid.io' and _pool is not None:
        import copy
        if not hasattr(_pool,'_nile_pool'):
            scoped=copy.copy(_pool);scoped.cooldown_scope='nile:';_pool._nile_pool=scoped
        return _pool._nile_pool
    return None


class KeyPool:
    def __init__(self, redis, extra_file='', *, production=False, clock=time.time, credit_rate=0, request_rate=0, primary_budget=0, extra_budget=0, reserve=0.1, daily_budgets=None):
        if production and redis is None:
            raise ProviderUnavailable("Credential quota storage unavailable")
        self.redis, self.extra_file, self.production, self.clock = redis, extra_file, production, clock
        self.local = {}; self.lock = threading.Lock(); self.credit_rate = credit_rate; self.request_rate = request_rate
        self.primary_budget, self.extra_budget, self.reserve = primary_budget, extra_budget, reserve
        self.daily_budgets = dict(daily_budgets or {}); self.cooldown_scope=''
        import re
        if any(not re.fullmatch(r"[0-9a-f]{64}", identity) or budget<0 for identity,budget in self.daily_budgets.items()):
            raise ValueError("Invalid per-credential budget configuration")

    @staticmethod
    def identity(key): return hashlib.sha256(key.encode()).hexdigest()

    def keys(self, primary):
        values = [primary.strip()]
        if self.extra_file:
            try:
                values += [s.strip() for s in Path(self.extra_file).read_text().splitlines() if s.strip() and not s.lstrip().startswith('#')]
            except FileNotFoundError: pass
        values = list(dict.fromkeys(v for v in values if v))
        if any(not 16 <= len(v) <= 512 or any(c.isspace() for c in v) for v in values):
            raise ProviderUnavailable('Invalid server credential configuration')
        return values

    def until(self, key):
        name = 'trongrid:key:blocked:' + self.cooldown_scope + self.identity(key)
        if self.redis is not None:
            try: return float(self.redis.get(name) or 0)
            except Exception:
                if self.production: raise ProviderUnavailable('Credential cooldown storage unavailable')
        return self.local.get(name, 0)

    def is_daily(self, key):
        name = 'trongrid:key:daily:' + self.cooldown_scope + self.identity(key)
        if self.redis is not None:
            try:
                value = self.redis.get(name)
                if value is not None: return int(value)==1
            except Exception:
                if self.production: raise ProviderUnavailable('Credential cooldown storage unavailable')
        elif name in self.local: return bool(self.local[name])
        return self.until(key)-self.clock()>60

    def select(self, primary, excluded=(), *, cost=0, foreground=False):
        now = self.clock(); waits = []; reserved = False; daily = []
        for key in self.keys(primary):
            if key in excluded: continue
            until = self.until(key)
            if until <= now:
                if self.can_spend(key, primary, cost, foreground): return key
                reserved = True; waits.append(300)
            else:
                waits.append(until-now); daily.append(self.is_daily(key))
        raise ProviderRateLimit(max(1, min(waits, default=86400)), daily_quota=not reserved and bool(daily) and all(daily), budget_exhausted=reserved)

    def _billing_metadata(self, key):
        name='trongrid:key:billing:'+self.identity(key)
        try:
            raw=self.redis.get(name) if self.redis is not None else self.local.get(name)
            import json
            return json.loads(raw) if raw else {}
        except Exception:
            if self.production:raise ProviderUnavailable('Billing reconciliation storage unavailable')
            return {}

    def usage_keys(self, key):
        hour = int(self.clock()//3600)
        prefix = 'trongrid:key:credits:'+self.identity(key)+':'
        if self._billing_metadata(key).get('resetHourUTC') == 0:
            # Only use UTC days after a real provider summary established reset.
            day=int(self.clock()//86400)
            return ['trongrid:key:adjustment:'+self.identity(key)+':'+str(day)]+[prefix+str(h) for h in range(day*24,hour+1)]
        return ['trongrid:key:repair:'+self.identity(key)]+[prefix+str(h) for h in range(hour-24,hour+1)]

    def metered_today(self, key):
        hour=int(self.clock()//3600);day=int(self.clock()//86400)
        names=['trongrid:key:credits:'+self.identity(key)+':'+str(h) for h in range(day*24,hour+1)]
        if self.redis is not None:return sum(int(v or 0) for v in self.redis.mget(names))
        return sum(int(self.local.get(name,0)) for name in names)

    def reconcile(self, key, summary, *, metered_before, observed_at):
        """Import a trusted provider summary; never lower already charged usage.

        Capture metered_before BEFORE reading summary. Work concurrent with the
        read is conservatively counted again instead of risking a lost debit.
        No browser cookies or login credentials are persisted.
        """
        import json, math
        now=self.clock();day=int(now//86400)
        fields=('used_today','daily_limit','remaining','reset_at')
        if summary.get('usage_unit')!='credit' or any(type(summary.get(n)) not in (int,float) or not math.isfinite(summary[n]) or summary[n]<0 for n in fields):
            raise ValueError('Invalid provider credit summary')
        used,limit,remaining,reset=(summary[n] for n in fields)
        reset=reset/1000 if reset>10**12 else reset
        if not (day*86400<=observed_at<=now and now-observed_at<=300 and reset==(day+1)*86400 and used+remaining==limit and limit>0 and type(metered_before) is int and metered_before>=0):
            raise ValueError('Stale or inconsistent provider credit summary')
        identity=self.identity(key)
        adjustment='trongrid:key:adjustment:'+identity+':'+str(day)
        metadata='trongrid:key:billing:'+identity
        data=json.dumps({'resetHourUTC':0,'providerLimit':int(limit),'providerUsed':int(used),'observedAt':observed_at,'day':day},separators=(',',':'))
        amount=max(0,int(used)-metered_before)
        if self.redis is not None:
            self.redis.eval("local old=tonumber(redis.call('GET',KEYS[1]) or '0'); redis.call('SET',KEYS[1],math.max(old,tonumber(ARGV[1])),'EX',172800); redis.call('SET',KEYS[2],ARGV[2]); return 1",2,adjustment,metadata,amount,data)
        else:
            with self.lock:
                self.local[adjustment]=max(self.local.get(adjustment,0),amount);self.local[metadata]=data
        return self._billing_metadata(key)

    def budget(self, key, primary):
        configured=self.daily_budgets.get(self.identity(key), self.primary_budget if key == primary else self.extra_budget)
        verified=self._billing_metadata(key).get('providerLimit')
        return min(configured,verified) if configured and verified else configured

    def cap(self, key, primary, foreground):
        budget = self.budget(key, primary)
        return int(budget if foreground else budget*(1-self.reserve))

    def can_spend(self, key, primary, cost, foreground):
        if cost==0:return True
        cap = self.cap(key, primary, foreground)
        if cap == 0: return True
        names = self.usage_keys(key)
        if self.redis is not None:
            try: spent = sum(int(v or 0) for v in self.redis.mget(names))
            except Exception:
                if self.production: raise ProviderUnavailable('Credit accounting storage unavailable')
                spent = 0
        else: spent = sum(int(self.local.get(k,0)) for k in names)
        return spent+cost <= cap

    def spend(self, key, primary, cost, foreground):
        if cost==0:return True
        names = self.usage_keys(key); cap = self.cap(key,primary,foreground)
        if self.redis is not None:
            try:
                return bool(self.redis.eval("local n=0; for _,k in ipairs(KEYS) do n=n+tonumber(redis.call('GET',k) or '0'); end; local c=tonumber(ARGV[1]); local cap=tonumber(ARGV[2]); if cap>0 and n+c>cap then return 0 end; redis.call('INCRBY',KEYS[#KEYS],c); redis.call('EXPIRE',KEYS[#KEYS],93600); return 1",len(names),*names,cost,cap))
            except Exception:
                if self.production: raise ProviderUnavailable('Credit accounting storage unavailable')
        with self.lock:
            spent = sum(int(self.local.get(k,0)) for k in names)
            if cap>0 and spent+cost>cap: return False
            self.local[names[-1]] = self.local.get(names[-1],0)+cost
            return True

    def pace(self, key, cost):
        if not self.credit_rate: return
        if cost > self.credit_rate:
            raise ProviderUnavailable('This method exceeds the configured credit rate')
        from app.providers import QUERY_REASON
        # Keep a slot for chain discovery and signing while a long history import
        # is running. Total per-key request/credit limits are never increased.
        try: live=bool(self.redis.get('tron:live-discovery:priority')) if self.redis is not None else False
        except Exception:live=False
        reserved=live and QUERY_REASON.get() not in {'block-stream','client-rpc','targeted'}
        credit_cap=max(cost,self.credit_rate-80) if reserved else self.credit_rate
        request_cap=max(1,self.request_rate-1) if reserved and self.request_rate else self.request_rate
        name = 'trongrid:key:pace:v3:' + self.identity(key)
        while True:
            until = self.until(key)
            if until > self.clock(): raise ProviderRateLimit(until-self.clock(), daily_quota=self.is_daily(key))
            if self.redis is not None:
                try:
                    import uuid
                    wait = float(self.redis.eval("local t=redis.call('TIME'); local now=tonumber(t[1])+tonumber(t[2])/1000000; redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-tonumber(ARGV[5])); local rows=redis.call('ZRANGE',KEYS[1],0,-1,'WITHSCORES'); local used=0; for i=1,#rows,2 do used=used+tonumber(string.match(rows[i],':(%d+)$')) end; local cost=tonumber(ARGV[1]); local cap=tonumber(ARGV[2]); local count=#rows/2; local reqcap=tonumber(ARGV[4]); if used+cost>cap or (reqcap>0 and count>=reqcap) then for i=1,#rows,2 do used=used-tonumber(string.match(rows[i],':(%d+)$')); count=count-1; if used+cost<=cap and (reqcap==0 or count<reqcap) then return tostring(math.max(0,tonumber(rows[i+1])+tonumber(ARGV[5])-now)) end end end; redis.call('ZADD',KEYS[1],now,ARGV[3]..':'..ARGV[1]); redis.call('EXPIRE',KEYS[1],3); return '0'",1,name,cost,credit_cap,str(uuid.uuid4()),request_cap,PACE_WINDOW_SECONDS))
                except Exception:
                    if self.production: raise ProviderUnavailable('Credential pacing storage unavailable')
                    wait = 0
            else:
                now = self.clock()
                with self.lock:
                    rows = [(t,c) for t,c in self.local.get(name,[]) if t>now-PACE_WINDOW_SECONDS]
                    used = sum(c for _,c in rows); wait = 0
                    count = len(rows)
                    if used+cost>credit_cap or (request_cap and count>=request_cap):
                        for stamp,previous_cost in rows:
                            used -= previous_cost; count -= 1
                            if used+cost<=credit_cap and (not request_cap or count<request_cap):
                                wait = max(0,stamp+PACE_WINDOW_SECONDS-now); break
                    else: rows.append((now,cost))
                    self.local[name] = rows
            if wait <= 0: return
            time.sleep(wait+.002)

    def status(self, primary):
        rows=[]
        for index,key in enumerate(self.keys(primary)):
            until=self.until(key)
            rows.append({'id':self.identity(key)[:10], 'slot':'primary' if index==0 else 'reserve',
                'blockedUntil':until if until>self.clock() else None,
                'dailyQuotaExhausted':until>self.clock() and self.is_daily(key),
                'available':until<=self.clock(),
                'configuredDailyCredits':self.budget(key,primary) or None})
        return rows

    def block(self, key, seconds, *, daily_quota=None):
        # Never shorten an existing daily ban because a concurrent request saw
        # a shorter frequency limit. Raw credentials are never written to Redis.
        name = 'trongrid:key:blocked:' + self.cooldown_scope + self.identity(key)
        until = self.clock() + max(1, seconds)
        reason = 'trongrid:key:daily:' + self.cooldown_scope + self.identity(key)
        daily = seconds>=3600 if daily_quota is None else daily_quota
        if self.redis is not None:
            try:
                self.redis.eval("local old=tonumber(redis.call('GET',KEYS[1]) or '0'); local n=tonumber(ARGV[1]); if n>old then redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[2]); redis.call('SET',KEYS[2],ARGV[3],'EX',ARGV[2]); end; return 1", 2, name, reason, until, int(max(1, seconds))+60, int(daily))
                return
            except Exception:
                if self.production: raise ProviderUnavailable('Credential cooldown storage unavailable')
        with self.lock:
            if until > self.local.get(name,0): self.local[name] = until; self.local[reason] = daily


def reset_wait(response, now=None):
    now = time.time() if now is None else now
    # Prefer provider-supplied absolute reset time. Otherwise conservatively
    # quarantine for 24 hours; do not guess midnight or probe an exhausted key.
    for header in ('X-RateLimit-Reset', 'RateLimit-Reset'):
        try:
            stamp = float(response.headers.get(header, ''))
            if stamp > 10**12: stamp /= 1000
            if now < stamp <= now + 172800: return stamp-now
        except (ValueError, TypeError): pass
    try:
        from datetime import datetime
        body = response.json()
        for name in ('reset_at','resets_at','resetAt'):
            raw = body.get(name) if isinstance(body, dict) else None
            if raw:
                stamp = datetime.fromisoformat(str(raw).replace('Z','+00:00')).timestamp()
                if now < stamp <= now+172800: return stamp-now
    except (ValueError, TypeError): pass
    return 86400
