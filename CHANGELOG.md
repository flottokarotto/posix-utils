# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- Pure Ada 2022 GPR library (`posix_utils.gpr`) with minimal C11 POSIX shim (`c_src/posix_utils_shim.c`), supporting `static`, `static-pic`, and `relocatable` builds in `debug` and `release` modes.
- `Posix_Utils.Errno`: thread-safe `strerror_r` error formatting, `Set_Error`, and `Is_Would_Block` complementing `GNAT.OS_Lib.Errno`.
- `Posix_Utils.Time`: `tzset` refresh, `Remaining_Slew`, and smooth/stepped system clock adjustment (`Adjust_Clock`, `Set_Clock`, `Select_Mode`) via `adjtime(3)` and `clock_settime(2)`.
- `Posix_Utils.Memory`: generic `Operations` (`Memset`, `Zero`, `Secure_Zero` via `explicit_bzero`) and glibc `Malloc` controls (`Set_Option`, `Trim`) without background tasks.
- `Posix_Utils.Process`: UID/GID queries, CERT POS37-C `Drop_Privileges_Permanent`, `Daemonize`, and shell-injection-free `Spawn`/`Run`/`Run_Shell` via `fork`/`execvp`/`poll`.
- `Posix_Utils.Filesystem`: `statvfs` disk space info, `/proc/mounts` parser with octal unescaping & `Is_Mount_Point`, and `Change_Ownership` (by name or ID, optional recursive traversal).
- `Posix_Utils.Network`: interface index (`if_nametoindex`), sysfs MAC address, and `getifaddrs` IPv4/IPv6 CIDR address queries.
- `Posix_Utils.Sockets`: non-limited tagged `Socket_Type` handle (`No_Socket`, `From_FD`/`Release_FD`, `From_GNAT`/`As_GNAT`/`Release_To_GNAT`) plus optional RAII `Scoped_Socket` (`Make_Scoped`, `Adopt`, `Get`, `Release`) for `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_PACKET`, kernel `SO_TIMESTAMPNS` receive, and generic `Typed_IO`.
- `Posix_Utils.Inotify`: multi-instance RAII Linux `inotify` directory/file watcher with `poll` timeout.
- `Posix_Utils.System_Info`: `sysinfo(2)` wrapper and `/proc/meminfo` parser.
- `Posix_Utils.Validation`: pure-Ada validators for IPv4, IPv4 CIDR, IPv6, IPv6 CIDR, RFC 1123 hostnames, email addresses, and timezones.
- `Posix_Utils.SystemD` and `Posix_Utils.SystemD.NetworkD`: argument-vector `systemctl`/`hostnamectl`/`timedatectl` wrappers and `.network` config parser/writer.
- `Posix_Utils.Certificates`: pure-Ada/SPARK X.509 CA & leaf certificate generation (`Ed25519`, `ECDSA_P256`, `ECDSA_P384`, `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`), SANs, CN/hostname matching, and signature verification backed by vendored `SPARKTLS` / `SPARKx509` / `SPARKTLSCrypto-Lite` (zero OpenSSL dependency).
- Vendored dependency snapshot and provenance manifest (`vendor/manifest.toml`) plus standalone GPR config files (`vendor/*/config/*_config.gpr`, `vendor/sparktls_pki.gpr`).
- Self-contained test suite (`tests/posix_utils_tests.gpr`, `tests/src/test_runner.adb`), plus privileged root/systemd QEMU VM test runner (`tests/src/privileged_test_runner.adb`, `tests/vm/run_privileged_vm_tests.sh`).
- `0BSD` license (`LICENSE`).
