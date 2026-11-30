# Troubleshooting

**`cannot start capture ... Permission denied`**: run `denk capture` with `sudo`.
The output file then belongs to root; `sudo chown "$USER" FILE` before analyzing it.

**`cannot find -lpcap`** on Linux: install `libpcap-dev`, or build with
`--no-default-features` for file import only.

**`this build has no live capture`**: Windows builds import files only. Record
with Wireshark or `dumpcap`.

**`cut off` warning**: recording stopped mid-packet. Everything before is valid.

**Initiator and responder look swapped**: without a TCP handshake, Denk assumes
the first sender seen is the initiator. JSON marks these `"role_basis": "first_seen"`.
Start recording before the application connects.
