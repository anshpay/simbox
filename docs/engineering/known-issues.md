# Known issues and active verification gates

Record evidence against the tested commit using the [verification matrix](verification-matrix.md).

- **Immediate refreeze (`#MAIN-2`) was fixed in #89.** The bounded retry covers verified processes that stop late after `SIGSTOP`. Keep the 0 ms thaw-to-freeze case as a Linux regression check. Record inventory and freeze state, then verify thaw to Home and a separate boot, stop and immediate reboot.
- **Mac simulator acceptance remains open.** The [Offstage build](../PARITY.md#offstage-mac-build) verified the executable and its revision. Exercise `mac-native` on a Mac, verify the revision on screen, reject a deliberately wrong revision, restore app state and confirm cleanup of the owned simulator.
- **Device checks remain open.** Verify signed app installation and launch on a paired iPhone. Exercise the Python driver’s APK verification and sweeps on a running Android emulator with ADB.
- **Railway simulator boot remains unverified.** The hosted console and persistent storage have been tested. The separate [nonroot trial](../../deploy/railway/README.md) needs engine confirmation and uses ephemeral storage.
