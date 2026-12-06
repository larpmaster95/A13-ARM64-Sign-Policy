# A13 One UI 6.1 ARM64 — policy reconciliation v1 (offline only)

Use the existing private GitHub repository from the policy-and-signing kit. Copy these files into its root (including the new .github/workflows/reconcile.yml). Keep the original hybrid.zip and stock.zip unchanged. Run Actions > A13 ARM64 restrictive policy candidate > Run workflow. Download strict-reconciliation-v1 for same-runner confirmation if needed.

The script verifies the eight exact original CIL SHA-256 hashes and generates an offline candidate that narrows eight legacy allow rules at fixed source locations. It never changes neverallow/neverallowx, enforcement flags, image signatures or device files. The candidate is not installed or exported from CI. The full local compiler run completed: 157 neverallow diagnostics, 1 neverallowx, all five target platform checks absent. The original GitHub result had 162 + 1. The compilers are not identical environments. Strict validation still fails. Do not flash or install the candidate; restricting access could affect service behavior. The archive includes local-result.json and local-candidate.log so a new CI run is optional for confirming these findings. The original Samsung policy build environment is missing; a strict stock reference also fails.

No AVB signing or DSU installation is performed. All original images stay unchanged.
