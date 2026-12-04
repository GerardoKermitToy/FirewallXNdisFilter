# FirewallXNdisFilter monitor

Standalone C++20 monitor/client library for the Rust NDIS LWF on compatible physical and virtual host Ethernet adapters. The kernel image is **`FirewallXNdisFilter.sys`**; service/device names are `FirewallXNdisFilter`, and startup notification is `Global\FirewallXNdisFilter.DriverReady`. These names and the header-only namespace were renamed together; older-name aliases are not provided. It keeps the familiar `pmkext::Driver`, `Handlers`, verdict values and direct device access, without depending on a Portmaster source tree at build/run time. The 0.3.3.0 Connection API carries the host adapter `interface_index` immediately after `id`, without a process ID, and preserves complete IP packets.

## Header-only callback client

[FirewallXNdisFilter.hpp](include/FirewallXNdisFilter.hpp) is an independent C++20 Windows x64 client in namespace **`firewallxndisfilter`**, not `pmkext`. It needs no monitor sources or client library. MSVC automatically links its system Advapi32 dependency; other toolchains must link Advapi32 explicitly. Full method/type contracts are in the root [API reference](../README.md#lightweight-header-only-client).

`Client::Open()` waits **without a startup timeout** for `Global\FirewallXNdisFilter.DriverReady` after an open failure, except `ERROR_SHARING_VIOLATION`, which returns immediately even after a startup notification. Releasing another controller is not a startup signal; retrying a busy device is the caller's responsibility. The protected manual-reset event is reset before retrying to avoid stale signals and lost wakeups. Stop cancels the wait; there is no device polling. Once opened, `Run(callbacks, duration_ms)` uses the calling thread, blocking on data/stop/deadline; it creates no worker/poll thread of its own. There are no automatic statistics requests or verdicts. `on_connection_v4/v6` receive packed fixed-header and complete-IP payload pointers directly into the input buffer; `on_bandwidth_v4/v6` receive `(context, protocol, interface_index, entries, count)`, borrowing the entire packed tuple array in one call. No normalized event structures are rebuilt or individual entries/payloads allocated/copied; receive storage grows fallibly for larger bandwidth groups and is reused. All callback pointers/views expire on callback return. A head/tail cursor defers partial-frame compaction until writable space is short. Stop then join all callers before Close/destruction. An optional Run duration does not limit Open's startup wait.

The pointer callbacks replace the former unified `Connection` / `Bandwidth` callbacks in this header only. Fixed layouts have one-byte alignment and compile-time size/offset checks; read numeric fields by value, without taking naturally aligned integer pointers/references to them. Both this header and the separate `pmkext` API expose `interface_index:u32` immediately after `id:u64` and require driver wire version **0.3.3.0**. It is the host adapter index (`BaseMiniportIfIndex`), retained per attached module, not a guest interface or compartment ID. Packed ConnectionV4/V6 headers are 27/51 bytes. BandwidthV4/V6 entries remain 28/52 bytes; the shared interface index is in the group header, not repeated per entry. In pmkext it is `BandwidthStats::interface_index`. Do not mix older SYS/client generations.

[examples/callback_client.cpp](examples/callback_client.cpp) compiles as `callback_client.exe` without pmkext. It waits for startup, answers with PermanentAccept and limits the actual monitoring phase to ten seconds. It is a live example, not an offline test; do not run it incidentally. `header_client_tests` substitutes every device API and the production named event with fakes/private unnamed events, checking startup wait, idle pending read, cancellation/reaping, callback views, framing and large packets without opening the real device.

## Build and no-driver tests

On Windows x64 with CMake, the Visual Studio C++ toolchain and Rust 1.91+ installed (Rust is required for the offline native-driver tests), run these commands from the repository root in Windows Command Prompt (`cmd.exe`) or PowerShell:

```bat
cmake -S monitor -B monitor\build -G "Visual Studio 18 2026" -A x64 -DBUILD_TESTING=ON
```

```bat
cmake --build monitor\build --config Release --parallel
```

```bat
ctest --test-dir monitor\build -C Release --output-on-failure -L no-driver
```

For Visual Studio 2022 use `-G "Visual Studio 17 2022"`. Alternatively configure with Ninja from an x64 VS developer shell and add `-DCMAKE_BUILD_TYPE=Release`; the executable then appears directly in the build directory. A parent build can configure this CMake project without building a driver. Targets include `ndis_monitor`, `pmkext`, and `firewallx_ndis_filter_notify` (the separate NetCfg binding-policy DLL, built but never registered by CMake).

With the VS generator the executable is `monitor\build\Release\ndis_monitor.exe`. It deliberately uses an **as-invoker** manifest so `--help` and invalid-CLI tests need neither elevation nor a device. Actual device access still requires elevated Administrator/SYSTEM because of the driver's device ACL.

All MSVC targets, including static libraries, standalone header-client examples, setup tools and offline tests, compile with `/Zi`; EXE/DLL links use `/DEBUG:FULL` and `/PDBALTPATH:%_PDB%`. Release optimizations are preserved. Linker PDBs go to the build root (the configuration subdirectory with the VS generator), and the main package build copies the product PDBs to `dist/` alongside their binaries.

Offline native tests compile the production Rust NDIS, packet and device modules against generated WDK layouts with fake OS calls; they never build or load a SYS. Cargo uses a separate target directory with inherited kernel flags cleared. Use `-DBUILD_TESTING=OFF` to build only the native monitor/client/setup targets without Rust.

CTest registers **only no-driver tests**: exact IPv4/IPv6/event/command codecs and device-only lifecycle checks, fragmented streams and length limits, strict CLI/filter validation, startup-event races/cancellation with fake device opens and private local test events, delayed-verdict scheduling, output serialization, `--help`, and deliberately invalid CLI invocations. Additional offline tests cover LWF target/copy/ownership helpers, binding-policy decisions, mock management preflight and user-mode COM factory/lifetime. The notify DLL is loaded only as a normal DLL for that test; it is never registered. No test installs/loads/binds a driver, opens its device, or runs a monitoring session. The record-output test writes only in its CTest build working directory. Do not substitute a valid monitoring run when validating a build without explicit authorization.

## Installation and session startup

An NDIS LWF is a NetCfg network component, not a legacy demand-start service. Install explicitly using the native `dist/Install.exe`, which enables the filter's eligible NetCfg binding paths on compatible Ethernet adapters. Adapters that do not expose an eligible path, including Wintun/WireGuard, are not covered. From the repository root, use `.\dist\Install.exe --enable` to resume after a requested reboot and `.\dist\Uninstall.exe` for removal. The older ICS-only `Set-Binding.ps1` helper is retired and does not change bindings. Setup EXEs do not launch PowerShell/netcfg.exe. The monitor does not install, start or bind a driver.

`Driver::Open()` opens the existing `\\.\FirewallXNdisFilter` device only; it does not start an IPC server. `Driver::Install(...)` keeps its old signature but returns a descriptive **not supported** error without touching SCM or registry state. `Stop()` sends the existing shutdown IOCTL to end the device session and release pending packets; `Cleanup()` closes handles. Neither disables, uninstalls or unloads the LWF.

`Driver::GetFilteredDeviceCount(uint32_t& out, std::string& error)` queries the number of running NDIS filter modules, not installed/enabled bindings. The monitor prints `Filtered network devices: N (running NDIS modules)` at startup and on changes, querying at `--poll` intervals (default 1000 ms). Status lines use `--out`/`--timestamps`. Paused or detached modules do not count; a loaded driver can report zero. This is an instantaneous interception-state snapshot, not a traffic or connectivity test. Unsupported/failed queries produce a warning, not a fabricated zero, and subsequent polls retry without stopping monitoring.

`Driver::GetAdapterInfo(AdapterSnapshot&, error)` and header-only `Client::GetAdapterInfo(AdapterSnapshot&)` query all attached modules, including not-running ones. The monitor prints this snapshot once at startup, after version validation, honoring `--out`/`--timestamps`: instance/base/filter names, host interface indices/GUID/LUIDs, running state, MAC, media/duplex/link speeds, MTU and available general restart attributes. Values are the last NDIS-supplied data, not fresh OID queries; unknown fields and truncated names are labelled. A failed/unsupported query warns and monitoring continues; snapshots are unchanged on failure. See the root [adapter snapshot reference](../README.md#adapter-information-snapshot) for every field, validity flag and wire offset.

Connection headers print `id=... interface_index=...` for both IPv4 and IPv6, including with `--out` and `--timestamps`. The unsigned index comes from each event and identifies the host adapter at the interception point, not an interface inside the guest. Bandwidth headers likewise print `interface_index=...` once for the entire group.

`--duration` is optional; without it, monitoring ends on **Ctrl+C**. The console opens an existing device and reports an error if it is absent; it does not create or start a service. The independent header-only client still waits on DriverReady and never loads a driver.

A positive `--duration N` limits the monitoring phase. Zero/negative/junk durations, `.sys` positional arguments, process-suspension options, redirect verdicts and unsupported options fail before singleton/output/device access. `--help` is also offline-safe.

From the repository root, display help without accessing the device:

```bat
.\monitor\build\Release\ndis_monitor.exe --help
```

The following runtime examples require an installed/bound LWF, elevation and authorization for live traffic. The first runs until Ctrl+C:

```bat
.\monitor\build\Release\ndis_monitor.exe
```

```bat
.\monitor\build\Release\ndis_monitor.exe --duration 10 --only-logs
```

```bat
.\monitor\build\Release\ndis_monitor.exe --duration 30 --out run.log --timestamps --payload
```

```bat
.\monitor\build\Release\ndis_monitor.exe --duration 30 --filter-protocol 17
```

```bat
.\monitor\build\Release\ndis_monitor.exe --duration 30 --verdict block --match 192.0.2.10:53
```

Supported options include `--out`, `--filter-ip IP[:PORT]` (`[IPv6]:PORT` for IPv6), `--filter-protocol`, `--match`, `--verdict`, `--no-verdicts`, `--payload`, `--poll`, `--timestamps`, `--memory-stats` and `--verdict-delay-ms`. `--only-logs`, `--no-conn` and `--no-bandwidth` are retained. Numeric values and ports are validated without truncation or wrapping. Display filters combine with AND, never change verdicts, and IP/port pairs must match the same endpoint. `--match` selects the normalized `remote` endpoint reported by the driver in both directions on every interface; the console does not reverse direction, endpoints or bandwidth counters based on interface roles.

Duration/console-stop checks run at most 100 ms apart regardless of a longer `--poll`. Device I/O is joined before closing the controller. The monitor singleton is `Global\FirewallXNdisFilterMonitor.Singleton`.

## Wire format and NDIS semantics

* Event framing is unchanged: **`[u8 type][u32 body length LE][body]`**. Connection types 1/2 have no process-ID bytes; their complete prefixes, including the framing header, are 36/60 bytes for IPv4/IPv6. The `interface_index:u32` follows `id:u64`; this breaks compatibility with 0.3.1.0 and earlier. No compartment/sub-interface ID, TID or switch-port identity is exposed.
* `IOCTL_VERSION` is `CTL_CODE(40000, 0x800, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)` and returns `[0,3,3,0]`. Shutdown uses function `0x801`. `IOCTL_FILTERED_DEVICE_COUNT` uses function `0x802` / code `0x9C40E008` with the same buffered read/write access, no input and exactly four little-endian output bytes (`uint32_t`). It does not change the policy session or bindings. There is **no thread-ID IOCTL** or thread-ID query/printing.
* `IOCTL_ADAPTER_INFO` uses function `0x803` / `0x9C40E00C`, with buffered read/write access and empty input. Reply: a 16-byte LE header (`schema_version=1`, `entry_size=1760`, `count`, `running_count`) and exactly `count` entries. Count is bounded only by checked DWORD response-size arithmetic, not a 32-adapter quota. An undersized output holding the header returns a sizing reply with `ERROR_MORE_DATA`; clients grow from an initial 56336-byte buffer. This additive diagnostic does not change event version **0.3.3.0**. `adapter_info_tests` checks the kernel portable encoder against the C++ decoder, growth/races, name bounds/Unicode, malformed replies, unchanged failure outputs and monitor formatting, without opening a device.
* `Connection` contains **no `process_id`**: this NDIS layer cannot identify a process owner. `--filter-pid` is rejected; unused END compatibility types retain PID=0. `direction=0` is host NDIS receive; `1` is host NDIS send. On a guest-facing adapter these usually correspond to guest outbound and inbound, but this is not a general guest-ownership guarantee. `local` is the observed source on receive or destination on send; `remote` is the opposite endpoint. Normalization does not modify the captured packet. The monitor requires device version **0.3.3.0** and rejects older SYS versions before reading events.
* Local unicast/anycast IP endpoints bypass verdict events, cache and bandwidth accounting. While the address inventory is unavailable or stale, the driver temporarily bypasses policy instead of assuming a packet is transit. Address changes are not instantaneous. After validating a mixed local/transit NBL, the driver attempts one warning and splits it into one child per NB. Local children bypass policy; transit children obtain independent verdicts and do not use or populate the permanent cache. Unsupported metadata or NBL flags, malformed packets and IP/non-IP mixtures still drop the entire original NBL.
* `RESOURCES` receive indications pass directly without policy or reporting. Each `CONN`/verdict refers to **one owned NBL** (an original or a split child), not a process-owned socket. Split children use cloned NB/MDL descriptors that reference the original packet data without an extra split copy; connection-event capture still copies packet payload. The original NB chain remains unchanged. Incompatible classified transit-only flows, IP/non-IP mixtures and malformed or unsupported batches are dropped rather than representing just their first packet as the entire batch. While a controller is online, packet parsing, resource, send-completion and pause problems produce warning LogLine records when the log can be queued; a verdict timeout does not. At most 1000 LogLine records of any severity are queued, including any partially read record; a new LogLine replaces the oldest completely unread LogLine. Connection and bandwidth events are unaffected, and logs are not retained while offline.
* `payload_layer=3`; `payload` contains the **complete observed IP packet**, without Ethernet/VLAN headers or padding. `payload_size` is its full length, not a 256-byte capture. The maximum payload is **1048576 bytes (1 MiB)** and maximum complete connection record **1048636 bytes**. Oversized logical packets are dropped, never truncated into a Connection event. LSO/RSC payloads describe NDIS logical packets, not necessarily wire segments. A homogeneous multi-NB NBL still has one verdict and the complete first NB packet, not concatenated payloads.
* RecordStream assembles records across arbitrary read boundaries, growing heap storage fallibly for complete bandwidth groups beyond the connection-frame bound. The clients normally choose 65536-byte streaming chunks; this is not a driver read-size limit. Device read/write lengths have only native Windows DWORD/u32 bounds, and writes must contain a complete, nonempty command batch. Kernel captures are copied outside the policy spin lock into fallibly allocated nonpaged storage. Packet records, metadata, queues and NBL tokens have no configured byte budgets; NB chains have no fixed item quota. Actual allocation failure still uses the configured policy fallback without emitting a partial packet. Bandwidth counters, including per-NBL aggregate bytes, are 64-bit. The 1 MiB per-event payload and 512-byte log-record limits remain unchanged; nonpaged-pool exhaustion remains possible.
* Nonzero device reads **wait for data** in a cancel-safe queue without a count/byte admission quota. They never succeed empty on an idle queue. Stop/deadline cancels and reaps the pending overlapped read; shutdown/cleanup/unload cancel queued requests. Zero-length requests still succeed empty. There is no 10 ms idle read polling. Unexpected empty reads are errors. Fragmented/coalesced records use reusable storage with type-specific limits; malformed headers and oversized connection/log records terminate the session rather than inventing a synchronization boundary.
* Commands are **unframed** with fixed layouts. Supported IDs are Shutdown=0, Verdict=1, ClearCache=4, GetLogs=5, GetBandwidthStats=6 and PrintMemoryStats=7. UpdateV4=2/UpdateV6=3 remain named for source compatibility but are rejected; the former CleanEndedConnections command (8) is also rejected. The device version remains 0.3.3.0, so it cannot distinguish older drivers that accepted command 8.
* Verdict bytes **2..7** retain Accept/PermanentAccept/Block/PermanentBlock/Drop/PermanentDrop IDs. Block/PermanentBlock now request safe TCP RST or ICMP port-unreachable replies (IPv4 type 3/code 3, IPv6 type 1/code 4), including permanent cache hits; Drop/PermanentDrop and fallback remain silent. Replies reverse the observed NDIS path on the same adapter; unsafe/fragmented/offloaded cases may suppress a reply, and ICMP errors are limited to 100 per adapter per second. This needs a rebuilt SYS; the wire version remains 0.3.3.0. Redirect/undecided/failed values remain named in the enum for source compatibility but cannot be written. The entire command batch is validated before any write; the driver must independently validate at its own trust boundary.
* Permanent cache is **TCP/UDP only**. Each host `interface_index` owns four separate, dynamically growing tables (TCP/IPv4, UDP/IPv4, TCP/IPv6, UDP/IPv6) with no fixed entry limit. The hash and complete identity inside a table use **only normalized local/remote IP and port**; the interface index, protocol and IP family select the table, not fields hashed into its tuple. Full-tuple comparison handles collisions. Both directions and different VLANs share a decision for matching normalized tuples within one table; TCP/UDP, interfaces and IP families do not share entries. Pending verdict context uses only `interface_index`, never adapter/module ID, epoch, path or VLAN. Pause/detach explicitly invalidates existing IDs for that index; opaque NBL ownership and optional send cancellation remain separate from verdict identity.
* Cache memory uses a separate fallible nonpaged allocator without an aggregate byte budget. Hits need no event capture/allocation. Incremental growth/compaction migration runs only in the insertion path; expiry cleanup never rehashes. The driver checks pending timeouts every **1 second only while pending NBLs exist**, and requests a full cache-expiry sweep every **10 seconds only while nonempty cache banks exist**. A system work item scans the current/previous tables of all four TCP/UDP IPv4/IPv6 caches in one run, releasing the policy lock between short ranges; work is not spread across later timer ticks and overlapping requests are coalesced. Timers are cancelled when their candidates disappear; there is no 50 ms maintenance timer or monitor cleanup polling. On allocation failure the current verdict still applies, but a new entry is not stored; live decisions are not evicted for capacity. Clear-cache/session reset discards all tables, while attachment invalidation/detach discards all four caches only on that interface. `PrintMemoryStats` reports element counts, including separate TCP/UDP and IPv4/IPv6 cache counts; it does not report bytes or traffic counters.
* Cache TTL defaults to **60 seconds**. `PermanentAccept` uses a sliding idle timeout: each cacheable TCP/UDP packet admitted by the matching, unexpired entry resets its TTL, including traffic in the other direction but never the other transport protocol. Preliminary checks and uncacheable packets do not refresh it; expired entries require a new verdict. `PermanentBlock`/`PermanentDrop` keep a fixed TTL from verdict application, regardless of activity. Non-TCP/UDP packets never create or use permanent entries. Pending deadline defaults to **8 seconds**, with **fail-closed by default**; timeout fallback can be delayed by up to roughly the 1-second check interval plus DPC scheduling. Valid verdicts apply immediately, while late verdicts are rejected against the actual deadline. No new configuration wire protocol was introduced. `--no-verdicts` or a long delayed verdict leaves unanswered packets pending until timeout, then drops them by default. Without a controller or after disconnect, eligible transit IP traffic is dropped immediately except for the unavailable-inventory bypass; disconnect also clears cached allows. An explicit service `Parameters\FailClosed=0` opts into fail-open; the missing-value default is `1`. Non-IP control-frame bypass is unchanged.
* `GetBandwidthStats` emits one complete type-5/type-6 group per host interface, protocol and IP family. Body: `[protocol:u8][interface_index:u32 LE][count:u32 LE]`, then all `count` entries, each `[local_ip][local_port:u16 LE][remote_ip][remote_port:u16 LE][tx:u64 LE][rx:u64 LE]` (28 bytes IPv4, 52 IPv6). There is no artificial entry-count/frame-size cap or splitting, only checked native wire lengths and actual allocation. `transmitted_bytes` counts admitted IP bytes observed on host receive and `received_bytes` bytes on host send; these are guest-relative only on an appropriate adapter. Identical normalized tuples on different interfaces remain separate. Successfully queued groups reset their deltas; failed groups retain every counter. The 1 MiB connection payload and 512-byte log bounds are unchanged; records contain no PID and do not prove delivery.
* `PrintMemoryStats`/`GetLogs` use compatible `LogLine` records. Cache-expiry cleanup is automatic and does not require a monitor command. **No fake END event** is generated for timeout, cache expiry or monitor shutdown. Legacy END/bandwidth structs and callbacks remain available for compatible real input records.

The driver's fail-closed fallback is separate from the monitor's automatic verdict policy. The monitor still sends `PermanentAccept` by default while running; stopping it resumes default IP blocking. `--verdict` without `--match` applies to every observed event. Block/drop decisions can interrupt target host-vNIC traffic, including remote sessions. Delayed verdicts use the existing queue and do not suspend any process. Delays do not extend the driver's pending lifetime, and unsent work is discarded at shutdown.

## Direct device transport

The monitor uses only the existing driver device. All complete raw device records are decoded and delivered to the local `Handlers`; local automatic/delayed verdicts write directly to that device. There is no named-pipe server, handshake, attached-client state, external command forwarding, trusted-client executable check, or exclusive external record ownership.

The standalone `winrpc/` source directory is not a dependency of this monitor. Removing it from a deployment or source bundle does not affect monitor targets. The required device API version is now **0.3.3.0** for interface-grouped bandwidth, adapter-index Connection records and blocking reads. Full packet delivery and the PID-free Connection layout require the matching rebuilt SYS and monitor; the older transport removal alone did not require a SYS change.

## Source provenance and license

These are independent copies/adaptations of the local `C:\portmaster_v3` source snapshot **`542b4e4`**:

* `kext_client\include\PortmasterKext.h`, `DelayedVerdicts.h`, `RecordOutput.h`;
* `kext_client\src\PortmasterKext.cpp`, `main.cpp`;
* `kext_client\tests\ip_address_tests.cpp`, `delayed_verdict_tests.cpp`, `record_output_tests.cpp`;

`DriverProtocol.*`, `MonitorOptions.*`, standalone CMake wiring and new codec/CLI tests were added during the FirewallXNdisFilter adaptation. The copied client's SCM lifecycle, PID suspension, thread-ID IOCTL and redirect support were removed/disabled; the monitor does not load a driver. The monitor has no winrpc source, include, target or link dependency; the unused sibling sources are not built. No monitor source path points back to the original repository.

The original repository's **GNU GPL version 3** license is preserved verbatim as `LICENSE`; this adaptation retains that license. Source provenance does not imply that the original WFP driver's lifecycle or host process semantics apply to a host-adapter NDIS LWF.

## Full-packet/PID-free validation

The **0.3.0.0** Release build passed **17/17 no-driver CTest suites** and **44 Rust tests** (28 policy unit tests, five full-payload integration tests, four guest-direction tests and seven protocol tests). Codec coverage includes exact PID-free IPv4/IPv6 layouts, complete packets beyond 256 and 65536 bytes, maximum 1 MiB payloads, fragmented/coalesced reads, malformed bounds and version rejection. The codec suite also passed **50 consecutive offline repetitions**. Rust tests cover VLAN/padding exclusion, logical offload packets, queue byte pressure, allocation fallback, stale-event cleanup and partial reads surviving timeout. Formatting and strict host/kernel Clippy passed.

The rebuilt SYS, notify DLL, setup EXEs and catalog were signed; Authenticode and catalog membership passed, including the native setup tool's read-only package verification. No driver was installed, loaded, bound or opened, and no live monitor/traffic test was run. Actual NDIS full-buffer copies and filtering remain user-run validation; the matching SYS and monitor are both required.

## Historical startup-event validation

Before the full-packet/PID-free change, the startup-event/default-password Release build passed **17/17 no-driver CTest suites**, including **11** startup scenarios with fake device openers and private local events: duration/no-wait, already available, signal-before-event-open/wait, asynchronous signaling, stale/repeated signals, cancellation and named-object type collision. The startup suite also passed 50 consecutive offline repetitions; a separate build-options suite verifies eight default/environment/argument password-precedence cases. These tests do not open the installed device or exercise the real kernel notification/Ctrl+C path. That snapshot used wire version **0.2.1.0**; startup signaling required its rebuilt SYS.

## Device-only validation

Historical device-only snapshot (before native setup tool integration changed monitor help strings): on 2026-10-25, a fresh Release build in `build/monitor-device-only` passed **11/11 no-driver CTest suites**, including local device-session construction/cleanup and help/invalid-CLI checks that reject unsupported transport options. The compilation database and Ninja graph contain no winrpc/duplex-pipe sources, includes or link dependency. PE imports contain no named-pipe server APIs.

That snapshot executable was copied to `dist/hyperv_monitor.exe`: **94720 bytes**, SHA-256 **0737685EF30CFB12D0CA765B885672EAA4A0F024868CA2475F7188E3800D2087**. This supersedes the monitor hash in the earlier direction-fix report; driver wire version remains 0.2.1.0.

SYS, INF, CAT and the signed notify DLL in `dist/` were verified unchanged. No driver was installed, loaded or bound, no device was opened, and no live monitoring session was run. The user retains live traffic testing.

## Historical native setup integration

The initial native setup integration changed monitor help and unsupported-installation diagnostics to point to `dist/Install.exe` rather than the removed PowerShell installer. That Release build passed **14/14 no-driver CTest suites**, including the native setup workflow, INF and help/invalid-CLI tests. That snapshot's `dist/hyperv_monitor.exe`: **94720 bytes**, SHA-256 **6CB99E7BED9BD2825DAC12D17BFE18F80EDD5932DEE13E03BBC420DBFD2B56C9**. The driver protocol remained **0.2.1.0**; SYS/INF/CAT/notify DLL were unchanged in that snapshot. See [native setup validation](../install/console/README.md#offline-validation).

The later driver-store package **0.2.1.4** corrects setup/notify GUID inspection and non-PnP target lifecycle and passed **15/15** no-driver suites. Its authorized real installation completed with exit 0 and only the Default Switch binding enabled; this monitor and wire version 0.2.1.0 remain unchanged. No live monitor/traffic test was run. Historical package and retry instructions: [NetCfg identity fix](../docs/NETCFG-IDENTITY-FIX.md).
