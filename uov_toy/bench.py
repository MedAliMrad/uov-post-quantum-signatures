"""Benchmark (Task 5).  Run from the parent directory:  python -m uov_toy.bench"""
import statistics
import time

from .scheme import Params, keygen, sign, verify

N = 30


def bench_toy(p: Params):
    t = time.perf_counter(); pk, sk = keygen(p); kg = time.perf_counter() - t
    ts, tv, tries = [], [], []
    for i in range(N):
        m = b"benchmark %d" % i
        t = time.perf_counter(); sig = sign(sk, m); ts.append(time.perf_counter() - t)
        t = time.perf_counter(); assert verify(pk, m, sig); tv.append(time.perf_counter() - t)
        tries.append(sig.attempts)
    return dict(name=f"toy q={p.q} v={p.v} o={p.o}", pk=len(pk.to_bytes()),
                sk=len(sk.to_bytes()), sig=len(sig.to_bytes(p)),
                keygen=kg * 1e3, sign=statistics.mean(ts) * 1e3,
                verify=statistics.mean(tv) * 1e3, tries=statistics.mean(tries))


def bench_liboqs():
    try:
        import oqs
    except Exception as e:  # ImportError or missing shared lib
        print(f"[liboqs unavailable: {e}]"); return []
    names = [a for a in oqs.get_enabled_sig_mechanisms()
             if a.startswith("OV-")]
    rows = []
    for name in names:
        with oqs.Signature(name) as s:
            t = time.perf_counter(); pk = s.generate_keypair(); kg = time.perf_counter() - t
            ts = tv = 0.0
            for _ in range(N):
                t = time.perf_counter(); sig = s.sign(b"benchmark"); ts += time.perf_counter() - t
                t = time.perf_counter(); s.verify(b"benchmark", sig, pk); tv += time.perf_counter() - t
            rows.append(dict(name=name, pk=len(pk), sk=s.details["length_secret_key"],
                             sig=len(sig), keygen=kg * 1e3, sign=ts / N * 1e3,
                             verify=tv / N * 1e3, tries=float("nan")))
    return rows


if __name__ == "__main__":
    rows = [bench_toy(Params(16, 12, 6)), bench_toy(Params(16, 20, 10)),
            bench_toy(Params(31, 14, 8))] + bench_liboqs()
    print(f"{'scheme':26}{'pk B':>9}{'sk B':>9}{'sig B':>7}{'keygen':>9}{'sign':>9}{'verify':>9}  (ms)")
    for r in rows:
        print(f"{r['name']:26}{r['pk']:>9}{r['sk']:>9}{r['sig']:>7}"
              f"{r['keygen']:>9.2f}{r['sign']:>9.3f}{r['verify']:>9.3f}")