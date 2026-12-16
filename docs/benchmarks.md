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

## Removing per-packet formatting from the hot path

Profiling the engine with Valgrind (callgrind, 2 load balancers × 2 fast paths) showed the single reader thread doing 78% of all CPU work, and two-thirds of all work was formatting every packet's IP and MAC addresses as text. Nothing used the MAC text, and the engine immediately parsed the IP text back into numbers. The parser now keeps addresses as numbers, and packets are moved between threads instead of copied.

| Profile (same capture) | Before | After |
|---|---|---|
| Total CPU work | 2.05 billion instructions | 0.57 billion (−72%) |
| Packet parser | 1.45 billion instructions | 19.5 million (74× less) |
| Reader thread's share of the work | 78% | 25% |

Same machine as above, median of 3 runs:

| Layout | Before | After | Speed-up |
|---|---|---|---|
| 1 × 1 | 106,152 packets/s (7.07 s) | 294,145 packets/s (2.55 s) | **2.8×** |

## Overall, one worker thread

| Version | Packets/s | Gbit/s |
|---|---|---|
| Original | 5,526 | 0.02 |
| After the eviction fix | 106,152 | 0.36 |
| After removing per-packet formatting | 294,145 | 1.01 |

**53× faster in total.**

## Throughput by thread layout (current)

| Layout (LB × FP) | Worker threads | Median time (s) | Packets/s | Gbit/s |
|---|---|---|---|---|
| 1 × 1 | 1 | 2.55 | 294,145 | 1.01 |
| 1 × 2 | 2 | 2.57 | 292,090 | 1.00 |
| 2 × 2 | 4 | 3.34 | 224,852 | 0.77 |
| 2 × 4 | 8 | 4.24 | 176,801 | 0.61 |
| 4 × 4 | 16 | 2.96 | 253,650 | 0.87 |

AMD Ryzen 7 7730U (8 cores / 16 threads), Windows 11, MSVC Release, median of 3 runs. Every run forwarded or dropped all 750,000 packets.

**More threads still do not help, and the reason has changed.** Inspecting a packet now takes well under a microsecond, so handing it between threads costs more than the work itself. Each packet crosses three queues (reader → load balancer → fast path → output), and every crossing locks a mutex and may wake a sleeping thread. The reader and output stages also handle every packet on a single thread. The next step for scaling is to move packets between threads in batches, so that one lock and one wake-up cover many packets.