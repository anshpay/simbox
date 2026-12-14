# Known issues at the pilot checkpoint

Check current review replies, including resolved conversations, before acting on this historical list. Mark a fix verified only on the tested commit.

- [PR 60](https://github.com/anshpay/simbox/pull/60) had a base conflict at the checkpoint. The stack owner needs to reconcile the base and repeat affected checks before integration.
- [PR 66 at d1cfac1](https://github.com/anshpay/simbox/commit/d1cfac1578bde897ce95dcd0a3d586370e4918cf) had green CI and open correctness findings. The [review](https://github.com/anshpay/simbox/pull/66#pullrequestreview-6335453626) covers identity after rescan failure, strict record parsing, cached grants and freeze references. A [reply on a resolved discussion](https://github.com/anshpay/simbox/pull/66#discussion_r4916754849) covers failed cleanup after thaw. The builder owns the fixes. The reviewer must replay the cases on the next head.
- A live immediate reboot previously failed on a2c6fb1. The infrastructure verifier must record home readiness and the running state on the reviewed replacement commit. An offline pass cannot close this item.
- The non-strict listing experiment produced two withdrawn permission errors. Use the production strict reader for the baseline and keep injected failures separate.
