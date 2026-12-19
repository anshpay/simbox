# Known issues and active verification gates

Record evidence against the tested commit using the [verification matrix](verification-matrix.md).

- **Immediate refreeze (`#MAIN-2`) was fixed in #89.** The bounded retry covers verified processes that stop late after `SIGSTOP`. Keep the 0 ms thaw-to-freeze case as a Linux regression check. Record inventory and freeze state, then verify thaw to Home and a separate boot, stop and immediate reboot.
- **Live hardware sign-off remains open.** Exercise `mac-native` and Tart on suitable Macs and signed app installation and launch on a paired iPhone. The [Android 15 run](../benchmarks.md#candidate-verification) verified APK installation and an adapter-assisted sweep. Repeat with direct driver launch and capture across two emulators.
- **Thaw readiness.** Repeat the SIGSTOP test with immediate and delayed inventory on every cycle. Record time to healthy Home separately from process resume. Verify the input listener and retain the first failing observation. Repeat new-device boots with an empty translation cache separately.
- **Railway simulator boot remains unverified.** The hosted console and persistent storage have been tested. The separate [nonroot trial](../../deploy/railway/README.md) needs engine confirmation and uses ephemeral storage.
