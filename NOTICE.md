# Legal, Trademark & Third-Party Software Notice

## Independent Project & Trademarks

`simbox` is an independent, open-source developer-tooling project released under the MIT License (see `LICENSE`).
The MIT License applies only to the source code; see `TRADEMARK.md` for `simbox`'s trademark and branding policy.
It is **not affiliated with, endorsed by, sponsored by, or associated with Apple Inc.**

Apple, macOS, iOS, iPadOS, watchOS, tvOS, visionOS, iPhone, iPad, Apple Watch,
Apple TV, Apple Vision Pro, Mac, MacBook, Xcode, Swift, SwiftUI, Metal, and
CoreSimulator are trademarks or registered trademarks of Apple Inc., registered
in the U.S. and other countries and regions. All product names, trademarks, and
registered trademarks are property of their respective owners and are used here
solely for nominative identification of compatibility targets.

## No Apple Software Distributed

**Simbox does not distribute Apple software.** This applies to the source
repository, packages, container images, releases and CI artifacts. They do
**not** include, mirror, bundle, or distribute:

- macOS, iOS, iPadOS, watchOS, tvOS, or visionOS operating systems or disk images;
- Xcode, Apple SDKs, Simulator runtimes, IPSWs, `SimulatorHID`,
  `CoreSimulatorBridge`, device models (`*.usdz`), or any Apple binaries;
- Apple developer certificates, credentials, tokens, or DRM/copy-protection
  circumvention tools.

## Apple licensing risks

**Check your rights before downloading Apple components, even for local tests.**
Downloading the MIT-licensed simbox code gives you no rights to Apple software.
Editing your own source on Linux is a different activity from extracting Xcode,
running an Apple Simulator runtime, using an Apple SDK or booting macOS.
Apple's standard terms restrict those activities even if you never sign in,
charge money or submit an app.

### Where the restrictions apply

- **Native simulators and builds.** The [Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf)
  (opening notice and §§2.1, 2.5, 2.7) limits execution to Apple-branded
  products running macOS. It restricts separate SDK use, copying, modification
  and redistribution. Running extracted components on Linux falls outside
  that standard grant. A public download URL or your own Xcode archive
  does not change the terms.
- **VMs.** The [macOS Tahoe license](https://www.apple.com/legal/sla/docs/macOSTahoe.pdf)
  (§§2–3) prohibits running macOS on non-Apple computers. Its §2B(iii)
  allows up to two additional virtual instances for specified purposes on
  an Apple-branded computer you own or control that already runs macOS.
  This does not authorize a generic Linux KVM host. Check the
  [license for your exact release](https://www.apple.com/legal/sla/),
  including any separate beta or organizational terms.
- **Cloud and CI.** The Xcode agreement restricts server uploads, hosting and
  shared network use. Check permission before uploading even a private copy
  or sharing an image, cache, volume or snapshot. Verify the provider's
  hardware, access and leasing arrangements. The developer team remains
  responsible for its service providers. Under §2.9 of the program agreement,
  a third-party Service Provider cannot submit apps to the App Store or use
  TestFlight on your behalf. Keep prerelease materials and
  screenshots confidential where required.
- **Accounts and data.** Check that your team permits the tool and that Apple
  authorizes the access method before signing in or provisioning devices.
  Keep production signing keys, API keys, customer data and account sessions
  out of untrusted hosts and shared backups. Persistent volumes, logs and
  snapshots can outlive the instance. Use test data and back up your work
  before changing a VM or restoring a snapshot.

### What could happen to an app or team?

We found no published Apple rule that automatically bans an app or developer
just for using simbox. Apple does reserve the following rights under the
[Apple Developer Program License Agreement](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/)
(see also §§2.1–2.9 and 9 for software, account and confidentiality rules).

- **Rejection or removal.** Apple can reject an app or update, stop TestFlight
  distribution or stop offering existing apps for download (§§6–7 and
  Schedule 1 §6.3). A successful upload does not guarantee approval.
- **Certificate revocation.** Apple can revoke signing certificates (§5.4).
  This can block new uploads and invalidate pending builds. With active
  membership, revocation of an App Store distribution certificate alone
  leaves existing App Store apps available. Revoking a Developer ID
  certificate can prevent new installations outside the Mac App Store.
  See [Apple's certificate guidance](https://developer.apple.com/help/account/certificates/certificates-overview).
- **Loss of program access.** A breach by an authorized developer can put
  the whole team's membership and other apps at risk. Section 11.2 gives
  30 days from awareness or notice to remedy many breaches. Some grounds,
  including confidentiality violations or dishonest conduct, allow termination
  immediately on notice. Termination ends program rights and can require
  the team to stop using services and destroy copies of Apple software and
  confidential material (§11.3).
- **Legal and financial exposure.** Section 2.6 explicitly warns that
  breaches of its restrictions can expose you to damages or prosecution.
  Whether either applies depends on the conduct and applicable law.
  Schedule 1 also requires you to cover certain losses and legal costs
  Apple incurs from claims arising from a breach.

### Before signing or submitting

Use an authorized Mac environment and a supported Xcode and SDK combination.
Test on real target devices, check signing and entitlements, and exclude
Simulator artifacts and any Apple components you lack rights to distribute.
Review [upload requirements](https://developer.apple.com/news/upcoming-requirements/)
and [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/).
Rebuilding on a Mac does not retroactively authorize earlier use. Answer
Apple’s compliance questions promptly and accurately (§3.1). If you
already used a questionable workflow, pause distribution and ask your team
account holder, [Apple Developer Support](https://developer.apple.com/contact/)
or qualified counsel about your specific circumstances.

**Simbox's Mac and Linux signing routes are experimental.** Simbox makes no
claim that Apple has reviewed or approved either one.

- **Mac:** signing runs on your own authorized Mac, for example with
  `simbox physical-ios export`, `simbox build --step sign -- <signing command>` or
  `simbox interop xtool run sign`.
- **Linux:** signing does not use a Mac. **Warning: all signing on Linux goes
  against the advice above to use an authorized Mac. You do it at your own
  risk.** This covers every Simbox command that signs on Linux, for example
  `simbox dev device deploy`, `simbox dev ship`, `simbox dev flutter ship`,
  `simbox dev flutter build --install` and `simbox dev nosdk ship`. The risks
  to your app, certificates and developer account are listed under
  [What could happen to an app or team?](#what-could-happen-to-an-app-or-team)

This summary is informational, not legal advice. Your agreements, any
separate permissions and applicable law govern.

## Disclaimer & User Responsibility

`simbox` is provided **"as is"**, without warranty of any kind, express or
implied. The author and contributors are **not responsible or liable for
anything you do with this software** — including how you use, modify, deploy,
or distribute it, any resulting damages or data loss, or any legal or
licensing consequences. You use `simbox` entirely at your own risk.

Any user who configures external engines or Apple developer tools with `simbox`
is solely responsible for obtaining those components lawfully through official
channels and complying with all applicable third-party licenses, export rules,
and Apple Inc. Software License Agreements (including hardware restrictions in
Apple's macOS Software License Agreement).

## Attribution (Recommended, Not Required)

Beyond the standard MIT License condition requiring preservation of the
copyright and permission notice in copies or substantial portions of the
software, truthful plain-text attribution linking back to `simbox`
(`https://github.com/anshpay/simbox`) — consistent with `TRADEMARK.md` — when
you use or build on this project is appreciated and recommended; it is a
friendly request, not a legal necessity.

## Third-Party Engines

`simbox` invokes external open-source engines (such as `x86sim` and `reims-vgpu`)
strictly out-of-process. Each external engine is governed by its own license
and terms.
