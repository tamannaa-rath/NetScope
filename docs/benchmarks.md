# Benchmarks

Throughput of the full engine, measured with [`benchmarks/netscope_bench.cpp`](../benchmarks/netscope_bench.cpp).

## Method

The benchmark generates a synthetic capture and runs the whole pipeline on it: reading the file, parsing, load balancing, classification, rule checks and writing the output file.

- **Traffic:** 150,000 TLS connections, 5 packets each (SYN, ClientHello with SNI, then 3 data packets of 600 bytes), so 750,000 packets in total. 512 connections are active at once, and their packets are interleaved like real traffic.
- **Thread layouts:** 1×1, 1×2, 2×2, 2×4 and 4×4 (load balancers × fast paths per load balancer).
- **Measurement:** wall-clock time of `processFile`, median of 3 runs per layout. Each run checks that every packet was either forwarded or dropped.
- **Build:** Release.

To reproduce:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/netscope_bench
```

On Windows: `cmake --build build --config Release`, then `build\Release\netscope_bench.exe`. The capture is about 320 MB and is deleted afterwards.

## Connection-table eviction fix

Each fast path keeps at most 100,000 connections. When the table was full, every new connection triggered a scan of all 100,000 entries to find the oldest one to evict, so each new connection cost O(n). The tracker now keeps connections in a least-recently-used list, which makes eviction O(1).

The slowdown appears whenever one fast path sees more than 100,000 connections, here in the 1×1 layout.

Machine: AMD Ryzen 7 7730U (8 cores / 16 threads), 14 GB RAM, Windows 11, MSVC 19.44 Release build · Date 2026-12-16

"Before" was measured at the commit that added the benchmark (one run per layout); "after" at the commit with the fix (median of 3 runs).

| Layout | Before: time | Before: packets/s | After: time | After: packets/s | Speed-up |
|---|---|---|---|---|---|
| 1 × 1 | 135.73 s | 5,526 | 7.07 s | 106,152 | **19.2×** |

Layouts with more than one fast path were barely affected, because each fast path's table stayed under 100,000 connections.

## Throughput by thread layout (after the fix)

| Layout (LB × FP) | Worker threads | Median time (s) | Packets/s | Gbit/s |
|---|---|---|---|---|
| 1 × 1 | 1 | 7.07 | 106,152 | 0.36 |
| 1 × 2 | 2 | 7.54 | 99,523 | 0.34 |
| 2 × 2 | 4 | 8.85 | 84,729 | 0.29 |
| 2 × 4 | 8 | 9.45 | 79,393 | 0.27 |
| 4 × 4 | 16 | 9.72 | 77,153 | 0.26 |

Same machine and build as above, median of 3 runs. Every run forwarded or dropped all 750,000 packets.

**More worker threads do not make it faster.** Throughput is highest with one fast path and falls slightly as threads are added. The workers are not the bottleneck: each packet also passes through the single reader thread and the single output thread. The reader is the likely limit, because the parser formats every IP and MAC address as text and the engine then parses the IPs back into numbers, and each packet is copied several times on its way through the pipeline. Profiling and removing that per-packet overhead is the next step before adding threads can help.