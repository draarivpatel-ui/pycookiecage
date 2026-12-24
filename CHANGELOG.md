# Changelog

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.1.0 - 2026-12-23

- Refused numeric cookie domains that use a bare `0x` label as zero while still accepting ordinary names that contain numbers.

## 1.0.0 - 2026-11-26

Initial release.

- Strict RFC 6265 cookie serialization and incoming Cookie header parsing.
- Case-insensitive `__Host-` and `__Secure-` invariant enforcement, cookie-tossing duplicate rejection, HMAC-SHA256 signed values, a guard, a command line interface, and type information.
