# Security

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/ahmetbilgay/denk/security/advisories/new).
Never open a public issue, and never attach a real capture: describe it or
provide a synthetic reproducer. Only the latest `main` is supported before 1.0.

## Threat model

Capture files and packets are untrusted input. Panics, out-of-bounds access,
memory use unrelated to input size, and terminal escape injection are
vulnerabilities. Memory use is proportional to file size, up to the limits in
`denk_inspector::Limits`. Output files are created owner-readable on Unix and
never overwrite existing files. `unsafe` code is forbidden in this workspace;
libpcap, used for live capture, is C code outside that guarantee. Prefer
capturing with privileges and analyzing without them.

Vulnerabilities in games or their services are out of scope: report them to
their owners.
