# NetScope

![CI](https://github.com/tamannaa-rath/NetScope/actions/workflows/ci.yml/badge.svg)

A multithreaded deep packet inspection (DPI) engine in C++17. It reads a packet capture, identifies which application each connection belongs to, even for encrypted HTTPS traffic, and writes out a filtered capture with blocked traffic removed.

```
input.pcap ──► NetScope ──► output.pcap (blocked flows removed)
                  │
                  └──► report: packets, connections, applications
```

## What it does

- **Parses** Ethernet, IPv4, TCP and UDP headers from a PCAP file.
- **Tracks connections** by their five-tuple (source IP, destination IP, source port, destination port, protocol).
- **Identifies applications** from the TLS ClientHello's Server Name Indication (SNI) for HTTPS, the `Host` header for HTTP, and the query name for DNS. HTTPS encrypts the traffic but not the domain in the first handshake message, so `www.youtube.com` is visible without decrypting anything.
- **Blocks** traffic by source IP, application, domain (with `*.example.com` wildcards) or port. Once a connection is identified as blocked, every later packet in it is dropped too.
- **Reports** packet, connection and per-application counts.

## Architecture

```
                 ┌──────────────┐
                 │ Reader thread │  reads the PCAP, parses headers
                 └──────┬───────┘
          hash(five-tuple) picks a load balancer
             ┌──────────┴──────────┐
             ▼                     ▼
      ┌─────────────┐       ┌─────────────┐
      │    LB 0     │       │    LB 1     │   load balancers
      └──┬───────┬──┘       └──┬───────┬──┘
   hash(five-tuple) picks a fast path
         ▼       ▼             ▼       ▼
      ┌─────┐ ┌─────┐       ┌─────┐ ┌─────┐
      │ FP0 │ │ FP1 │       │ FP2 │ │ FP3 │     fast paths: classify,
      └──┬──┘ └──┬──┘       └──┬──┘ └──┬──┘     apply rules
         └───────┴──────┬──────┴───────┘
                        ▼
                ┌───────────────┐
                │ Output thread │  writes forwarded packets
                └───────────────┘
```

Every stage runs on its own thread, and stages are connected by bounded thread-safe queues.

**Design decisions:**

- **Flow affinity by hashing.** Both hops hash the five-tuple, so every packet of a connection reaches the same fast path. Each fast path owns its own connection table, so no locks are needed on the hot path.
- **Bounded queues for backpressure.** When a stage falls behind, its queue fills and the stage before it waits instead of using unlimited memory.
- **Lossless shutdown.** Shutdown goes front to back. Each stage closes its input queue, finishes every packet still in it, and only then exits. A test checks that 20,000 packets sent through deliberately slow workers all come out.

## Performance

`benchmarks/netscope_bench` generates a 750,000-packet capture of 150,000 TLS connections and measures end-to-end throughput for several thread layouts. Results and method are in [docs/benchmarks.md](docs/benchmarks.md).

With one worker thread, throughput went from 5,526 to 294,145 packets per second (1.0 Gbit/s) on an 8-core laptop, 53× in total, through two fixes:

- **Connection eviction (19.2×).** Once the connection table held 100,000 connections, every new connection scanned the whole table to find one to evict. A least-recently-used list made eviction O(1).
- **Per-packet formatting (2.8×).** Profiling with Valgrind showed two-thirds of all CPU work going into formatting IP and MAC addresses as text that was never used. The parser now keeps them as numbers, and packets are moved between threads instead of copied, so the engine does 72% less work.

More worker threads do not make it faster yet: per-packet work is now so small that passing packets between threads costs more. The benchmarks page explains why and what would fix it.

## Building

Needs CMake 3.16+ and a C++17 compiler. There are no other dependencies.

**Linux / macOS**

```bash
cmake -S . -B build
cmake --build build -j
```

The program is `build/dpi_engine`.

**Windows (Visual Studio 2022)**

```powershell
cmake -S . -B build -G "Visual Studio 17 2022"
cmake --build build --config Release
```

The program is `build\Release\dpi_engine.exe`.

## Running

```bash
./build/dpi_engine test_dpi.pcap output.pcap
./build/dpi_engine test_dpi.pcap output.pcap --block-app YouTube --block-domain "*.tiktok.com"
./build/dpi_engine capture.pcap output.pcap --lbs 4 --fps 4
```

| Option | Meaning |
|---|---|
| `--block-ip <ip>` | Drop traffic from this source IP |
| `--block-app <app>` | Drop an application, for example `YouTube`, `Facebook`, `TikTok` |
| `--block-domain <domain>` | Drop a domain; `*.example.com` matches subdomains |
| `--rules <file>` | Load rules from a file with `[BLOCKED_IPS]`, `[BLOCKED_APPS]`, `[BLOCKED_DOMAINS]` and `[BLOCKED_PORTS]` sections |
| `--lbs <n>` | Number of load balancer threads (default 2) |
| `--fps <n>` | Fast path threads per load balancer (default 2) |
| `--verbose` | Print more detail |

`test_dpi.pcap` is a small sample capture. Regenerate it with `python3 generate_test_pcap.py`.

## Tests

41 GoogleTest tests cover:

- **Packet parsing:** TCP and UDP fields, truncated and malformed headers, fields at unaligned addresses.
- **Payload inspection:** SNI, HTTP Host and DNS extraction, including a ClientHello cut off at every possible length.
- **Rules:** IP, application, exact and wildcard domain, and port rules, and saving and loading rules files.
- **Connection tracking:** least-recently-used eviction, keeping connection state, and cleanup.
- **Robustness:** 20,000 randomly corrupted packets through every parsing step.
- **The whole engine:** captures run end to end with blocking rules, in several thread layouts, checking that every packet is either forwarded or dropped.
- **Shutdown:** 20,000 packets through deliberately slow workers, all of which must come out.

```bash
ctest --test-dir build --output-on-failure
```

On Windows, add `-C Release`. CMake downloads GoogleTest the first time you configure.

To run the tests under a sanitizer (Linux or macOS, GCC or Clang):

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DNETSCOPE_SANITIZER=address   # AddressSanitizer + UBSan
cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DNETSCOPE_SANITIZER=thread    # ThreadSanitizer
```

CI runs all four builds on every push: Linux Release, AddressSanitizer + UBSan, ThreadSanitizer, and Windows (MSVC).

## Project structure

```
include/                 headers
src/
  main_dpi.cpp           command-line program
  dpi_engine.cpp         creates the threads and runs the pipeline
  load_balancer.cpp      routes packets to fast paths by five-tuple hash
  fast_path.cpp          classifies connections and applies rules
  connection_tracker.cpp per-fast-path connection table
  rule_manager.cpp       IP, application, domain and port rules
  sni_extractor.cpp      TLS SNI, HTTP Host and DNS extraction
  packet_parser.cpp      Ethernet, IPv4, TCP and UDP parsing
  pcap_reader.cpp        PCAP file reading
  types.cpp              shared types and SNI-to-application mapping
tests/                   automated tests
benchmarks/              throughput benchmark
docs/                    benchmark results
generate_test_pcap.py    builds the sample capture
```

## Limitations

- Reads PCAP files; it does not capture live traffic.
- IPv4 over Ethernet only.
- The TLS ClientHello must fit in one packet; TCP streams are not reassembled.
- QUIC (HTTP/3) traffic is not classified.

---

Tamanna Rath