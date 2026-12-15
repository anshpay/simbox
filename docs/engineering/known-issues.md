# Known issues and active verification gates

Record evidence against the tested commit using the [verification matrix](verification-matrix.md).

- **Immediate refreeze (`#MAIN-2`)** remains open. Reproduce the 0 ms gap between thaw and freeze on a live Linux host. Record the command outcomes, inventory and freeze state, then check that the simulator can thaw and reach Home again. Keep the separate boot, stop and immediate reboot check.
- **Darwin and Android sign-off** remains open. Exercise `mac-native`, Tart and paired physical iOS devices on suitable Macs, and Android on a host with an emulator and ADB. Mocked tests cover driver contracts only.
- **Slice 4B** still needs Helm and Kubernetes manifests, a dedicated Coolify template and multi-architecture OCI publication including ARM64. Existing Compose instructions do not establish those deployment paths.
