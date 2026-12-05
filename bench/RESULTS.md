# DAIS Performance Benchmark Results (T-051)

- **Target:** Remote PostgreSQL (`ep-soft-river-bdcdgx9o.c-8.us-east-2.aws.neon.tech:5432`)
- **Workload:** `pgbench -c 4 -j 2 -T 15 -M prepared` (TPC-B-like read/write mix, scale=1)
- **DAIS Proxy Resource Usage during load:** CPU: 0.5%, RSS: 13.0 MiB

## Latency Summary (ms)

| Path | Transactions | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| Direct PostgreSQL (`remote`) | 20 | 2062.92 | 4966.36 | 6101.39 |
| DAIS Proxy (enforce mode) | 20 | 2051.83 | 4801.91 | 5714.92 |
| **Proxy Overhead (delta)** | — | **-11.09** | **-164.45** | **-386.47** |

## Direct PostgreSQL Output

```
pgbench (18.4 (Ubuntu 18.4-0ubuntu0.26.04.1), server 17.12 (82f091e))
starting vacuum...end.
transaction type: <builtin: TPC-B (sort of)>
scaling factor: 1
query mode: prepared
number of clients: 4
number of threads: 2
maximum number of tries: 1
duration: 15 s
number of transactions actually processed: 20
number of failed transactions: 0 (0.000%)
latency average = 2849.276 ms
initial connection time = 2859.314 ms
tps = 1.403866 (without initial connection time)
```

## DAIS Proxy Output (Enforce Mode)

```
pgbench (18.4 (Ubuntu 18.4-0ubuntu0.26.04.1), server 17.12 (82f091e))
starting vacuum...end.
transaction type: <builtin: TPC-B (sort of)>
scaling factor: 1
query mode: prepared
number of clients: 4
number of threads: 2
maximum number of tries: 1
duration: 15 s
number of transactions actually processed: 20
number of failed transactions: 0 (0.000%)
latency average = 2744.254 ms
initial connection time = 3099.283 ms
tps = 1.457591 (without initial connection time)
```
