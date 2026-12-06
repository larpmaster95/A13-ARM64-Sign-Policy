A13 One UI 6.1 ARM64 — offline validation

The two input ZIPs contain your existing collected policy fragments, not ROM images.
Use a private GitHub repository if you upload these proprietary firmware-derived inputs.
Run Actions > A13 ARM64 strict policy validation > Run workflow. Two independent jobs
run strict secilc with MLS, multiple declarations, generated attribute expansion,
policy version 31. No neverallow checks are disabled. Download both small artifacts.
The workflow uses up to 10 minutes per compiler invocation and records timeout explicitly.
This checks only the collected CIL inputs, not full device or runtime policy.
The existing partial logs and comparison JSON are included. Do not change policy rules
based only on generated attribute numbers or partial counts.

Optional sign_copies.py: for an authorized AVB signing key pair that you already possess,
use an official avbtool.py (Android 14) and OpenSSL on PATH. Run --help for arguments.
It verifies input hashes, creates new copies, adds standard hashtree footers, verifies
against your public key and records hashes. Keep private keys local; never upload them.
A local valid signature does not mean Samsung DSU trusts the key. No key enrollment,
bootloader changes, verification bypasses, or phone commands are included.
All images remain offline candidates. No installation-ready claim.
