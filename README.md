# Posix_Utils — Ada 2022 POSIX & Linux Library

A modern, self-contained Ada 2022 GPR library providing safe, typed bindings for POSIX and Linux system APIs.

## Key Features

- **Pure Ada 2022 + Minimal C11 Shim**: Compiles cleanly with `-gnat2022 -gnatwa -gnatwe` and `-std=c11 -Wall -Wextra -Werror`.
- **Zero External Crate Dependencies**: Standalone GPR build (`posix_utils.gpr`) with no Alire or third-party framework coupling.
- **RAII Resource Management**: `Posix_Utils.Sockets.Socket_Type` and `Posix_Utils.Inotify.Watcher` derive from `Ada.Finalization.Limited_Controlled`, automatically closing file descriptors on scope exit.
- **Deterministic Initialization**: No implicit elaboration-time background tasks.
- **Thread-Safe & Reentrant**: Per-instance `Watcher` handles, `strerror_r`, `getpwnam_r`/`getgrnam_r`, and aligned `CMSG_SPACE` timestamp buffers.
- **Command-Injection Safe**: Subprocesses execute directly via `fork` + `execvp` (`Posix_Utils.Process.Spawn`/`Run`) with dual-pipe `poll` capture and no shell interpolation.

## Package Hierarchy

| Package | Purpose |
| :--- | :--- |
| `Posix_Utils` | Root package & base exceptions (`Posix_Error`, `Invalid_Argument`) |
| `Posix_Utils.Errno` | Thread-safe `strerror_r` error formatting (complements `GNAT.OS_Lib.Errno`) |
| `Posix_Utils.Time` | `tzset` refresh and smooth/stepped clock adjustment (`Adjust_Clock`, `Set_Clock`, `Remaining_Slew` via `adjtime`/`clock_settime`) |
| `Posix_Utils.Memory` | Generic `Operations` (`Memset`, `Zero`, `Secure_Zero`) and `Malloc` (`Set_Option`, `Trim`) |
| `Posix_Utils.Process` | UID/GID queries, CERT POS37-C `Drop_Privileges_Permanent`, `Daemonize`, `Spawn`/`Run` (use `GNAT.OS_Lib`/`GNAT.Sockets` for PID/hostname) |
| `Posix_Utils.Filesystem` | `statvfs` disk space, `/proc/mounts` parser & `Is_Mount_Point`, `Change_Ownership` |
| `Posix_Utils.Network` | Interface index (`if_nametoindex`), sysfs MAC address, `getifaddrs` IPv4/IPv6 CIDR queries |
| `Posix_Utils.Sockets` | RAII `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_PACKET` sockets, `SO_TIMESTAMPNS`, `GNAT.Sockets` handoff, generic `Typed_IO` |
| `Posix_Utils.Inotify` | Multi-instance RAII Linux `inotify` watcher with `poll` timeout |
| `Posix_Utils.System_Info` | `sysinfo(2)` wrapper and `/proc/meminfo` parser |
| `Posix_Utils.Validation` | Pure-Ada IPv4/IPv6/CIDR/hostname/email/timezone validators |
| `Posix_Utils.SystemD` | Safe `systemctl`, `hostnamectl`, and `timedatectl` wrappers |
| `Posix_Utils.SystemD.NetworkD` | `.network` configuration file reader/writer and networkd restart helper |
| `Posix_Utils.OpenSSL` | Safe `openssl` CLI helpers for RSA keys, CAs, SAN-enabled certs, and CN extraction |

## Building & Testing

### Build Static Library (Debug, default)
```sh
gprbuild -p -P posix_utils.gpr
```

### Build Relocatable Library (Release)
```sh
gprbuild -p -P posix_utils.gpr -XLIBRARY_TYPE=relocatable -XBUILD_MODE=release
```

### Build & Run Test Suite
```sh
gprbuild -p -P tests/posix_utils_tests.gpr
./tests/bin/test_runner
```

### Build Vendored SPARKTLS Stack (Optional)
Vendored TLS/crypto crates (`SPARKTLS` with `SPARKTLSCrypto-Lite` as drop-in) are tracked in [`vendor/manifest.toml`](vendor/manifest.toml) and build without Alire:
```sh
GPR_PROJECT_PATH="$PWD/vendor/libkeccak:$PWD/vendor/sparknacl:$PWD/vendor/sparkx509:$PWD/vendor/sparktlscrypto:$PWD/vendor/sparkmlkem:$PWD/vendor/sparkmldsa:$PWD/vendor/sparkentropy:$PWD/vendor/sparktls" \
  gprbuild -p -P vendor/sparktls/sparktls.gpr
```

## Usage Examples

### Safe Subprocess Execution
```ada
declare
   Args : Posix_Utils.Process.Argument_List;
   Res  : Posix_Utils.Process.Command_Result;
begin
   Args.Append ("-n");
   Args.Append ("hello; world");
   Res := Posix_Utils.Process.Spawn ("printf", Args);
   if Posix_Utils.Process.Succeeded (Res) then
      --  Use Ada.Strings.Unbounded.To_String (Res.Stdout)
      null;
   end if;
end;
```

### RAII Unix Socket with `SO_TIMESTAMPNS`
```ada
declare
   Sock   : Posix_Utils.Sockets.Socket_Type;
   Buf    : Ada.Streams.Stream_Element_Array (1 .. 256);
   Last   : Ada.Streams.Stream_Element_Offset;
   TS     : GNAT.C_Time.timespec;
   Has_TS : Boolean;
begin
   Sock.Open_Unix_Datagram;
   Sock.Bind_Unix ("/tmp/example.sock");
   Sock.Set_Timestamp_Ns (True);
   Sock.Set_Receive_Timeout (1.0);
   Sock.Receive_With_Timestamp (Buf, Last, TS, Has_TS);
end; -- Automatically closed on scope exit
```

### Inotify Directory Watcher
```ada
declare
   W  : Posix_Utils.Inotify.Watcher;
   WD : constant Posix_Utils.Inotify.Watch_Descriptor := W.Add_Watch ("/tmp/watch_dir");
   Ev : constant Posix_Utils.Inotify.Event_Vectors.Vector := W.Wait_Events (Timeout => 0.5);
begin
   --  Process events; W.Close / Finalize cleans up automatically
   W.Remove_Watch (WD);
end;
```

### Smooth / Stepped System Clock Adjustment
```ada
declare
   use type Posix_Utils.Time.Adjustment_Mode;
   Mode : constant Posix_Utils.Time.Adjustment_Mode :=
     Posix_Utils.Time.Adjust_Clock (Offset => 0.25, Max_Slew => 0.5);
begin
   --  Mode = Slewed (gradual adjtime(3) when |Offset| <= Max_Slew)
   --  Mode = Stepped (immediate clock_settime when |Offset| > Max_Slew)
   null;
end;
```

## Dependencies & Licenses

### Core Library (`posix_utils`)
- **External Ada/C Crate Dependencies:** None (`0` external crates).
- **Build Toolchain:** Ada 2022 (`gnat`), C11 (`gcc`), `gprbuild`, and standard Linux/POSIX `libc`.
- **Optional Runtime CLI Tools:**
  - `openssl` (for `Posix_Utils.OpenSSL`)
  - `systemctl`, `hostnamectl`, `timedatectl` (for `Posix_Utils.SystemD` and `Posix_Utils.SystemD.NetworkD`)

### Vendored Dependencies (`vendor/`)
All vendored crates are pinned and documented in [`vendor/manifest.toml`](vendor/manifest.toml):

| Crate | Upstream / Repository | Version / Ref | Commit Hash | License | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sparktls` | [`docandrew/SPARKTLS`](https://github.com/docandrew/SPARKTLS.git) | `0.0.0` (`main`) | `1422b9efa8a43b2e60e18c035ca1b9740d07fe8c` | `BSD-3-Clause` ([`LICENSE`](vendor/sparktls/LICENSE), [`NOTICE`](vendor/sparktls/NOTICE)) | TLS 1.2 / 1.3 stack |
| `sparktlscrypto` | [`flottokarotto/SPARKTLSCrypto-Lite`](https://github.com/flottokarotto/SPARKTLSCrypto-Lite.git) | `0.0.1` (`master`) | `4d0d7762f16fba87df6c09cde388a4217f64079a` | `BSD-3-Clause` ([`LICENSE`](vendor/sparktlscrypto/LICENSE), [`NOTICE`](vendor/sparktlscrypto/NOTICE)) | Drop-in replacement for `docandrew/sparktlscrypto` |
| `sparkx509` | [`docandrew/sparkx509`](https://github.com/docandrew/sparkx509.git) | `0.0.1` (`master`) | `b12974fb66cd4c69ceca4f1d040ec4a4fc1d269c` | `BSD-3-Clause` ([`LICENSE`](vendor/sparkx509/LICENSE), [`NOTICE`](vendor/sparkx509/NOTICE)) | X.509 parsing & RFC 5280 validation |
| `sparkmlkem` | [`docandrew/sparkmlkem`](https://github.com/docandrew/sparkmlkem.git) | `0.0.1` (`master`) | `de70142b35ccedb30d7cbc2e9bd9b831319a299f` | `Apache-2.0` ([`LICENSE`](vendor/sparkmlkem/LICENSE), [`NOTICE`](vendor/sparkmlkem/NOTICE)) | FIPS 203 ML-KEM |
| `sparkmldsa` | [`docandrew/sparkmldsa`](https://github.com/docandrew/sparkmldsa.git) | `0.0.1` (`master`) | `49b69d33676fb87c4fd6172201ce895411d8c0b7` | `BSD-3-Clause` ([`LICENSE`](vendor/sparkmldsa/LICENSE)) | FIPS 204 ML-DSA |
| `sparkentropy` | [`docandrew/sparkentropy`](https://github.com/docandrew/sparkentropy.git) | `0.0.1` (`main`) | `3b6bc3587919429f7c0f4a9ce485cc85c5cdaf2e` | `BSD-3-Clause` ([`LICENSE`](vendor/sparkentropy/LICENSE), [`NOTICE`](vendor/sparkentropy/NOTICE)) | NIST SP 800-90B jitter entropy |
| `sparknacl` | [`rod-chapman/sparknacl`](https://github.com/rod-chapman/sparknacl.git) | `4.0.0` (`alire-index:4.0.1`) | `8e3cc2e6a67826cbfb1e36559238e03cb024a706` | `BSD-3-Clause` ([`alire.toml`](vendor/sparknacl/alire.toml)) | SPARKNaCl cryptographic library |
| `libkeccak` | [`damaki/libkeccak`](https://github.com/damaki/libkeccak.git) | `3.0.0` (`alire-index:3.0.0`) | `f33be1c8120196d90f600b14d669b11d16149bf9` | `BSD-3-Clause` ([`LICENSE`](vendor/libkeccak/LICENSE)) | SHA-3 / Keccak algorithms |

## License

`posix-utils` itself (`src/`, `c_src/`, `tests/`, `posix_utils.gpr`) is licensed under the **Zero-Clause BSD (`0BSD`)** license — see [`LICENSE`](LICENSE).

Third-party libraries vendored under `vendor/` retain their respective upstream licenses as listed in the table above and in [`vendor/manifest.toml`](vendor/manifest.toml).
