# Candidate-bound behavior inventory and remaining checklist

[Return to the full handover](../HANDOVER.md) · [Candidate evidence](EXACT-CANDIDATE-EVIDENCE.md)

The inventory contains every row of the current signed Desktop 0.2.13 ledger for commit `61f6a0ce34ac3ed496f9c14026574a9e4c5ee783`. Current evidence and predecessor evidence are labeled in each row. Receipt links can end in a failed parent job when an individual assertion succeeded before a separate case failed. The row observation limits the claim. A partial row needs all listed actions or a recorded external condition.

| Inventory | Fully tested | Partially tested | Untested | Blocked | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Full behavior inventory | 17 | 96 | 1 | 5 | 119 |
| Historical checklist membership | 3 | 86 | 1 | 5 | 95 |
| Currently applicable | 17 | 95 | 0 | 3 | 115 |

Sources are the original Markdown ledger (see private evidence archive) and the exact 119-row CSV (see private evidence archive). The current 102-row remaining CSV (see private evidence archive) contains all rows below with a status other than Fully tested. The historical 95-row CSV (see private evidence archive) tracks a fixed subset. It includes three now-full rows and is distinct from the current remaining queue.

## Fully tested behavior index

- [I01](#i01) Distribution authenticity and allowed platform. [Run 46399475759, artifact 15371281055](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759/artifacts/15371281055) · VERIFIED-VALIDATION-MEDIA.json (see private evidence archive)
- [I02](#i02) Fresh installation. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- [I04](#i04) Same-package reinstall. [Run 46404711090, artifact 15372450561](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372450561)
- [I05](#i05) In-place upgrade and downgrade refusal. [Run 46404711090, artifact 15370389423](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15370389423)
- [I08](#i08) Keep My Data and matching reinstall. [Run 46404711090, artifact 15372741722](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372741722)
- [I09](#i09) Uninstaller options and cancel. [Run 46404711090, artifact 15371428846](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15371428846)
- [I10](#i10) Delete All Data scope. [Run 46404711090, artifact 15373290792](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15373290792)
- [I11](#i11) Prepare and Quit without registered helper. [Run 46404711090, artifact 15372741722](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372741722) · [Run 46408713046, artifact 15372998048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408713046/artifacts/15372998048) · [Run 46409326380, artifact 15374244811](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374244811)
- [I17](#i17) Idle resource baseline. [Run 46404711090, artifact 15376994062](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15376994062)
- [W01](#w01) Ten-screen navigation. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- [W05](#w05) Open existing project and cancel picker. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- [W14](#w14) Local version edit, review, save and quit/reopen. [Run 46406728972, artifact 15375195575](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375195575)
- [V02](#v02) Persist an unassigned synthetic profile revision. [Run 46406728972, artifact 15374823779](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374823779)
- [G05](#g05) Initialize repository and inspect branches. [Run 46409033297, artifact 15376057885](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376057885) · [Run 46409033297, artifact 15376120817](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376120817)
- [C01](#c01) Installed CLI binary identification and command roster. [Run 46408713046, artifact 15372998048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408713046/artifacts/15372998048) · EXACT-PACKAGED-CLI-ROSTER.json (see private evidence archive)
- [C02](#c02) CLI READ default denial, explicit grant and revoke. [Run 46406190119, artifact 15372881762](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372881762) · [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860) · [Run 46409326380, artifact 15376714298](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15376714298)
- [C04](#c04) CLI grant expiry, process identity and reconnect. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46406728972, artifact 15376699156](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15376699156) · [Run 46409326380, artifact 15378123837](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15378123837)

## Work remaining by area

- **Installation, lifecycle and distribution (11)** [I03](#i03) · [I06](#i06) · [I07](#i07) · [I12](#i12) · [I13](#i13) · [I14](#i14) · [I15](#i15) · [I16](#i16) · [I18](#i18) · [I19](#i19) · [I20](#i20)
- **Workspace, configuration and version editing (14)** [W02](#w02) · [W03](#w03) · [W04](#w04) · [W06](#w06) · [W07](#w07) · [W08](#w08) · [W09](#w09) · [W10](#w10) · [W11](#w11) · [W12](#w12) · [W13](#w13) · [W15](#w15) · [W16](#w16) · [W17](#w17)
- **M (5)** [M01](#m01) · [M02](#m02) · [M03](#m03) · [M04](#m04) · [M05](#m05)
- **Vault and credential storage (8)** [V01](#v01) · [V03](#v03) · [V04](#v04) · [V05](#v05) · [V06](#v06) · [V07](#v07) · [V08](#v08) · [V09](#v09)
- **Git and GitHub (19)** [G01](#g01) · [G02](#g02) · [G03](#g03) · [G04](#g04) · [G06](#g06) · [G07](#g07) · [G08](#g08) · [G09](#g09) · [G10](#g10) · [G11](#g11) · [G12](#g12) · [G13](#g13) · [G14](#g14) · [G15](#g15) · [G16](#g16) · [G17](#g17) · [G18](#g18) · [G19](#g19) · [G20](#g20)
- **Tools and environment (15)** [T01](#t01) · [T02](#t02) · [T03](#t03) · [T04](#t04) · [T05](#t05) · [T06](#t06) · [T07](#t07) · [T08](#t08) · [T09](#t09) · [T10](#t10) · [T11](#t11) · [T12](#t12) · [T13](#t13) · [T14](#t14) · [T15](#t15)
- **Android, iOS and Store operations (8)** [A01](#a01) · [A02](#a02) · [A03](#a03) · [A04](#a04) · [A05](#a05) · [A06](#a06) · [A07](#a07) · [A08](#a08)
- **Installed CLI and delegation (14)** [C03](#c03) · [C05](#c05) · [C06](#c06) · [C07](#c07) · [C08](#c08) · [C09](#c09) · [C10](#c10) · [C11](#c11) · [C12](#c12) · [C13](#c13) · [C14](#c14) · [C15](#c15) · [C16](#c16) · [C17](#c17)
- **R (8)** [R01](#r01) · [R02](#r02) · [R03](#r03) · [R04](#r04) · [R05](#r05) · [R06](#r06) · [R07](#r07) · [R08](#r08)

## Historical checklist index

Fixed membership from the earlier signed baseline. A member’s current state is in its row.

- **Installation, lifecycle and distribution (9)** [I03](#i03) · [I06](#i06) · [I12](#i12) · [I13](#i13) · [I14](#i14) · [I15](#i15) · [I16](#i16) · [I18](#i18) · [I20](#i20)
- **Workspace, configuration and version editing (13)** [W02](#w02) · [W03](#w03) · [W04](#w04) · [W06](#w06) · [W08](#w08) · [W09](#w09) · [W10](#w10) · [W11](#w11) · [W12](#w12) · [W13](#w13) · [W15](#w15) · [W16](#w16) · [W17](#w17)
- **M (4)** [M01](#m01) · [M03](#m03) · [M04](#m04) · [M05](#m05)
- **Vault and credential storage (7)** [V03](#v03) · [V04](#v04) · [V05](#v05) · [V06](#v06) · [V07](#v07) · [V08](#v08) · [V09](#v09)
- **Git and GitHub (18)** [G03](#g03) · [G04](#g04) · [G05](#g05) · [G06](#g06) · [G07](#g07) · [G08](#g08) · [G09](#g09) · [G10](#g10) · [G11](#g11) · [G12](#g12) · [G13](#g13) · [G14](#g14) · [G15](#g15) · [G16](#g16) · [G17](#g17) · [G18](#g18) · [G19](#g19) · [G20](#g20)
- **Tools and environment (14)** [T01](#t01) · [T02](#t02) · [T03](#t03) · [T04](#t04) · [T05](#t05) · [T06](#t06) · [T07](#t07) · [T08](#t08) · [T10](#t10) · [T11](#t11) · [T12](#t12) · [T13](#t13) · [T14](#t14) · [T15](#t15)
- **Android, iOS and Store operations (8)** [A01](#a01) · [A02](#a02) · [A03](#a03) · [A04](#a04) · [A05](#a05) · [A06](#a06) · [A07](#a07) · [A08](#a08)
- **Installed CLI and delegation (15)** [C01](#c01) · [C04](#c04) · [C05](#c05) · [C06](#c06) · [C07](#c07) · [C08](#c08) · [C09](#c09) · [C10](#c10) · [C11](#c11) · [C12](#c12) · [C13](#c13) · [C14](#c14) · [C15](#c15) · [C16](#c16) · [C17](#c17)
- **R (7)** [R02](#r02) · [R03](#r03) · [R04](#r04) · [R05](#r05) · [R06](#r06) · [R07](#r07) · [R08](#r08)

## Installation, lifecycle and distribution

### I01

**Distribution authenticity and allowed platform** · **Fully tested** · Applicable.

- **Observed.** Verified both Developer ID packages, the signed images, notarization, Gatekeeper, four protected-main attestations and the Apple Silicon target.
- **Evidence class.** Exact signed media. [Run 46399475759, artifact 15371281055](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46399475759/artifacts/15371281055) · VERIFIED-VALIDATION-MEDIA.json (see private evidence archive)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043) · VERIFIED-MEDIA.json (see private evidence archive)

### I02

**Fresh installation** · **Fully tested** · Applicable.

- **Observed.** The ordinary signed Apple Silicon app installed on a clean hosted Mac, the launch bound to the original signed payload, and the original project picker worked.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662) · [Run 46326545685, artifact 15336453086](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326545685/artifacts/15336453086)

### I03

**Cold start and connection recovery** · **Partially tested** · Applicable.

- **Observed.** The ordinary signed app opened on a clean runner. The cold runtime/CLI denial readback timed out. A separate lifecycle run opened the bundled runtime and verified normal relaunch after forced process interruption during startup and idle.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860) · [Run 46404711090, artifact 15372450561](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372450561)
- **Remaining.** Complete a fresh cold-start and recovery journey including CLI denial readback.
- **Environment or authority.** Hosted Apple Silicon and later physical Apple Silicon
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if current timeout or failed recovery reproduces.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662)

### I04

**Same-package reinstall** · **Fully tested** · Applicable.

- **Observed.** The same verified Installer package reinstalled successfully on the hosted Mac and the original app reopened.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15372450561](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372450561)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15339800467](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15339800467)

### I05

**In-place upgrade and downgrade refusal** · **Fully tested** · Applicable.

- **Observed.** The hosted signed app upgraded from 0.2.12 with seeded user data intact, opened normally, and refused downgrade.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15370389423](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15370389423)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15339057198](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15339057198) · [Run 46332854304, artifact 15339473748](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15339473748) · [Run 46335866622, artifact 15340019906](https://github.com/Apdelrahman1911/mobile-release-kit-legacy-acceptance-0213/actions/runs/46335866622/artifacts/15340019906)

### I06

**Populated encrypted vault across upgrade** · **Untested** · Excluded by scope: backward compatibility for a populated encrypted Vault.

- **Observed.** No retained candidate-bound assertion for this row. Populated encrypted Vault upgrade was explicitly excluded from this first public release.
- **Evidence class.** None. No receipt recorded.
- **Remaining.** Retained in the historical inventory only. No qualification task is scheduled for this scenario.
- **Environment or authority.** Hosted Apple Silicon, original predecessor, disposable vault
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Untested. No receipt recorded.

### I07

**Archived upgrade journal reconciliation** · **Partially tested** · Applicable.

- **Observed.** The current signed upgrade reopened with its original archived journal identities and user files intact. The later maintenance/reinstall path stopped before original Prepare and Quit.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15373572684](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15373572684)
- **Remaining.** Complete the later original maintenance/Prepare and Quit and full retained-state reconciliation path.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15339473748](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15339473748) · [Run 46335449843, artifact 15340137465](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335449843/artifacts/15340137465)

### I08

**Keep My Data and matching reinstall** · **Fully tested** · Applicable.

- **Observed.** The matching signed remover kept seeded data and a Keychain fixture, the matching reinstall succeeded, and the exact app reopened with its bundled runtime. The separate Prepare and Quit check failed later.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15372741722](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372741722)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15339633143](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15339633143)

### I09

**Uninstaller options and cancel** · **Fully tested** · Applicable.

- **Observed.** The signed uninstaller exposed both modes, accepted cancellation before Installer and before Delete All Data, and refused the destructive data script while the app remained installed.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15371428846](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15371428846)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15338732736](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15338732736) · SIGNED-UNINSTALLER-DEFAULT.log (see private evidence archive)

### I10

**Delete All Data scope** · **Fully tested** · Applicable.

- **Observed.** The original signed Delete All Data path ran on seeded disposable files and Keychain state. Its expected cleanup and decoy preservation checks passed.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15373290792](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15373290792)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15338979048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15338979048)

### I11

**Prepare and Quit without registered helper** · **Fully tested** · Applicable.

- **Observed.** The installed app verified the helper was absent, kept Prepare and Quit disabled before explicit review, then settled the original maintenance worker as ObservedAbsent. The app quit, reopened on a fresh process with one normal window, and the helper remained absent.
- **Evidence class.** Exact installed-app journey. [Run 46404711090, artifact 15372741722](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372741722) · [Run 46408713046, artifact 15372998048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408713046/artifacts/15372998048) · [Run 46409326380, artifact 15374244811](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374244811)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46335449843, artifact 15340446643](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335449843/artifacts/15340446643) · [Run 46335449843, artifact 15340137465](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335449843/artifacts/15340137465) · [Run 46337200700, artifact 15340727613](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46337200700/artifacts/15340727613) · [Run 46343061693, artifact 15343685281](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343061693/artifacts/15343685281)

### I12

**Prepare and Quit with registered helper** · **Partially tested** · Applicable.

- **Observed.** Exact-tree static and fixture maintenance tests verified the declared native helper ownership and stop rules. The installed helper has yet to demonstrate registration.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-MAINTENANCE-XCODE-CONTRACTS.log (see private evidence archive)
- **Remaining.** Use a disposable host where ordinary service approval can be completed and confirm original registered helper and Prepare and Quit through its real finality.
- **Environment or authority.** Physical Apple Silicon or qualifying hosted host with native approval and reboot continuity
- **Historical baseline.** B · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46337642330, artifact 15340783054](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46337642330/artifacts/15340783054) · [Run 46338811194, artifact 15340854535](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46338811194/artifacts/15340854535) · [Run 46339447998, artifact 15341846352](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339447998/artifacts/15341846352) · [Run 46349107383, artifact 15345058973](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349107383/artifacts/15345058973) · [Run 46349727670, artifact 15346012011](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15346012011) · [Run 46354377039, artifact 15348101229](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46354377039/artifacts/15348101229) · [Run 46355716744, artifact 15347698431](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46355716744/artifacts/15347698431) · [Run 46356222088, artifact 15347969546](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46356222088/artifacts/15347969546) · CURRENT-SOURCE-ANDROID-NATIVE-SERVICE.log (see private evidence archive) · FROZEN-ANDROID-HELPER-INVENTORY.json (see private evidence archive) · [Run 46360186605, artifact 15350545639](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360186605/artifacts/15350545639) · [Run 46360922206, artifact 15350304988](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360922206/artifacts/15350304988)

### I13

**Exact-media physical installer and reboot** · **Blocked** · Applicable.

- **Observed.** Outstanding prerequisite from the previous qualification. Hosted Apple Silicon installs are verified. No exact-media receipt from the physical profile is available.
- **Evidence class.** External prerequisite / policy. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043)
- **Remaining.** Use an authorized disposable physical Apple Silicon profile for reboot and maintenance.
- **Environment or authority.** Owner-approved Apple Silicon macOS 26+ test profile with admin prompts
- **Historical baseline.** B · Confirmed · priority Critical · release gate Yes for exact physical qualification.
- **Previous signed candidate `511c6b6d`.** Blocked. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043)

### I14

**Damaged media, mismatched producer and unsafe install target** · **Partially tested** · Applicable.

- **Observed.** Thirteen protected-preflight media-verifier regressions passed in the approved tree, including wrong source and role bindings and tampered inventories. The exact frozen set passed. The verifier refused a different source commit and a changed byte in a disposable copy of the signed Remove image. The original verified media stayed intact.
- **Evidence class.** Exact media negative regression. EXACT-TREE-MEDIA-VERIFIER-REGRESSIONS.log (see private evidence archive) · EXACT-SIGNED-MEDIA-NEGATIVE-REGRESSION.json (see private evidence archive)
- **Remaining.** Exercise actual unsafe installation target, refusal of the wrong signed producer, and interrupted installation on a disposable host.
- **Environment or authority.** Hosted Apple Silicon and controlled verifier fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if any integrity gate accepts substitution.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043) · VERIFIED-MEDIA.json (see private evidence archive)

### I15

**Interruption, archive identity and disk pressure in Installer** · **Partially tested** · Applicable.

- **Observed.** Exact-tree maintenance tests verified approved predecessor and installed inventory custody and invalid-input refusal. Installer fault injection has no exact installed evidence yet.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-MAINTENANCE-XCODE-CONTRACTS.log (see private evidence archive)
- **Remaining.** Interrupt the installed package operation on an owned isolated fixture and confirm safe journal and no damaged predecessor. Exercise actual Installer disk pressure separately.
- **Environment or authority.** Disposable hosted APFS volume with fault injection
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for any recoverable interruption causing corruption or unauthorized effects.
- **Previous signed candidate `511c6b6d`.** Partially tested. APFS-ENOSPC.json (see private evidence archive) · [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662)

### I16

**Installation details and integrity display** · **Partially tested** · Applicable.

- **Observed.** Exact-tree UI controller tests covered original Installation details, refused observations and retained readback. Three extra static native readback assertions failed. The exact signed app submitted its original installation integrity check. Its runtime inventory matched and the installed record stayed unchanged.
- **Evidence class.** Exact installed-app subchecks and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · EXACT-TREE-MACOS-CUSTODY-REGRESSIONS.log (see private evidence archive) · [Run 46406728972, artifact 15378036302](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15378036302)
- **Remaining.** Verify the complete negative, stale and diagnostic display cases. The original ordinary integrity check passed.
- **Environment or authority.** Hosted Apple Silicon; disposable install with safe failure fixture
- **Historical baseline.** P · Confirmed · priority Medium · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. VERIFIED-MEDIA.json (see private evidence archive) · [Run 46344293289, artifact 15343139126](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46344293289/artifacts/15343139126)

### I17

**Idle resource baseline** · **Fully tested** · Applicable.

- **Observed.** The original signed same-process idle run on hosted macOS 26.7.2 collected all 720 five-second samples across 3711.5 seconds. It showed one settled window, 2.1% mean app CPU, 124848 KiB steady app memory and 142368 KiB peak app process-tree memory.
- **Evidence class.** Exact installed-app journey. [Run 46404711090, artifact 15376994062](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15376994062)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332854304, artifact 15341689474](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332854304/artifacts/15341689474)

### I18

**Sustained active work and contention** · **Partially tested** · Applicable.

- **Observed.** The original signed app completed 24 active workspace actions over 180.02 seconds in one process. Peak app memory was 146720 KiB, slowest action 2.625 seconds and the original project stayed unchanged. A later original fresh launch and reinstall passed, with a normal 3.3-second first-window readback. That run did not start the separately intended cold contention workload.
- **Evidence class.** Exact installed-app subchecks. [Run 46412492198, artifact 15375399849](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15375399849) · [Run 46415824872, artifact 15377492823](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46415824872/artifacts/15377492823)
- **Remaining.** Record bounded disk contention separately. Qualify real overlapping builds and recovery after those original native operations complete independently.
- **Environment or authority.** Hosted Apple Silicon, bounded disposable CPU/disk/test fixture
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if instability or data loss is reproduced.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339324252, artifact 15341836500](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339324252/artifacts/15341836500)

### I19

**Native certificate trust and issuer-fetch boundaries** · **Partially tested** · Applicable.

- **Observed.** Exact-tree tests verified closed Security-framework issuer policy and offline anchors, distrust and OSStatus handling, and no fallback when required symbols are missing.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-APPLE-VERSION-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Verify the relevant native certificate trust decisions and network boundary in the signed app using the supported sandbox.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Actions run 46289127614, job 141428512937](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46289127614/job/141428512937) · NATIVE-ISSUER-TRUST-141428512937.json (see private evidence archive)

### I20

**Signed product notices and packaging inventory** · **Partially tested** · Applicable.

- **Observed.** The signed installed runtime and its notices digest, ARM64 and trust-anchor inventory were read back.
- **Evidence class.** Exact installed signed app. [Run 46404711090, artifact 15372450561](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711090/artifacts/15372450561)
- **Remaining.** Verify original notice and detailed inventory presentation through the installed app.
- **Environment or authority.** Exact frozen images and SBOM/notice review
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes if a required notice is absent or a security finding is release-blocking.
- **Previous signed candidate `511c6b6d`.** Partially tested. VERIFIED-MEDIA.json (see private evidence archive) · FROZEN-INSTALL-NOTICE-READBACK.json (see private evidence archive)


## Workspace, configuration and version editing

### W01

**Ten-screen navigation** · **Fully tested** · Applicable.

- **Observed.** All ten original app navigation controls opened their matching destination and heading.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W02

**Window resizing, minimize and reopen** · **Partially tested** · Applicable.

- **Observed.** Resized the original app to two tested sizes and navigated Overview and Project settings at each. The independent signed window case minimized the original window and restored it to an actionable state. Its original fullscreen button was unavailable. The native fullscreen keyboard shortcut replay did not reach fullscreen. Resize, minimize and restore evidence remains intact.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860) · [Run 46409326380, artifact 15374244811](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374244811) · [Run 46406728972, artifact 15378036302](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15378036302)
- **Remaining.** Verify the native fullscreen round trip and preserved app state on an admitted host.
- **Environment or authority.** Hosted GUI, supplementary physical display tests
- **Historical baseline.** P · Confirmed · priority Low · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46333253201, artifact 15339177991](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46333253201/artifacts/15339177991) · [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186) · [Run 46336280301, artifact 15340168132](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336280301/artifacts/15340168132) · [Run 46343061693, artifact 15343685281](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343061693/artifacts/15343685281) · [Run 46344293289, artifact 15343139126](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46344293289/artifacts/15343139126)

### W03

**Contextual help, technical details, tabs and keyboard focus** · **Partially tested** · Applicable.

- **Observed.** Workspace tests verified that focus, helper approval and original listeners never submit actions implicitly.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete original native help, tabs, keyboard-only traversal and modal focus return.
- **Environment or authority.** Hosted signed GUI with desktop accessibility tooling
- **Historical baseline.** P · Confirmed · priority Medium · release gate No unless an essential journey becomes inaccessible.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186)

### W04

**Native File and Edit menus** · **Partially tested** · Applicable.

- **Observed.** The original signed application received Command-Q and displayed its native confirmation before exiting normally.
- **Evidence class.** Exact installed-app subchecks. [Run 46406728972, artifact 15375195575](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375195575)
- **Remaining.** Exercise the actual File and Edit menus, including native undo/redo, editing behavior and password-field redaction.
- **Environment or authority.** Hosted GUI and disposable credential test field
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes for a credential disclosure or unsafe Quit.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186)

### W05

**Open existing project and cancel picker** · **Fully tested** · Applicable.

- **Observed.** Cancelled the original native project picker, then selected and opened the intended existing project and read its saved configuration.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46333253201, artifact 15339177991](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46333253201/artifacts/15339177991) · [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W06

**Project recognition, alternate roots and invalid paths** · **Partially tested** · Applicable.

- **Observed.** The exact source accepted supported Android and iOS project fixtures and refused invalid or incomplete configuration and discovery contexts.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Verify alternate roots, ambiguous layouts, invalid/unreadable paths, symlinks and moves using the original signed pickers.
- **Environment or authority.** Hosted Apple Silicon with disposable project variants
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for incorrect project or outside-root writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W07

**Saved-project switching and selected-project isolation** · **Partially tested** · Applicable.

- **Observed.** The exact signed app opened the chosen fixture and showed saved configuration. The separate project switch and CLI isolation attempt reached a condition timeout.
- **Evidence class.** Exact installed signed app. [Run 46406728972, artifact 15373447694](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15373447694)
- **Remaining.** Verify the second original project, independent input and explicit READ transfer with distinct leases.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540) · [Run 46349924675, artifact 15345877607](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349924675/artifacts/15345877607) · [Run 46350720500, artifact 15346600576](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350720500/artifacts/15346600576)

### W08

**Separate unsaved drafts through switch and discard** · **Partially tested** · Applicable.

- **Observed.** The exact app kept its original metadata draft only in memory through a reviewed root change. The independent two-project draft route stopped before switch readback.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374647138](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374647138)
- **Remaining.** Verify independent project metadata, image and version drafts and selective discard, reload and ordinary quit.
- **Environment or authority.** Hosted GUI with two disposable Gradle/Xcode folders
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if drafts cross projects or silently disappear.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540) · [Run 46349924675, artifact 15345877607](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349924675/artifacts/15345877607) · [Run 46350720500, artifact 15346600576](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350720500/artifacts/15346600576)

### W09

**Start empty or suggested configuration** · **Partially tested** · Applicable.

- **Observed.** Exact source guided configuration tests verified initial drafts and explicit scoped Apply.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run the empty and suggested configuration flows on exact installed bytes and independently inspect their saved scope.
- **Environment or authority.** Hosted Apple Silicon, empty and malformed disposable projects
- **Historical baseline.** P · Confirmed · priority Medium · release gate No unless an existing settings file can be overwritten.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W10

**Initialize release files and callers** · **Partially tested** · Applicable.

- **Observed.** Exact-tree initialization transaction regression suite passed, including recovery and file preservation. The first signed batch preserved the fixture and failed to find the old project-picker locator before opening the new project. A screen inspection identified the actual control. The signed app rejected short and nonhex pins, canceled the review safely, and after explicit consent wrote the correct JSON content and pinned schema. All four callers, metadata and ignore changes matched their exact expected bytes. The repeat was a no-op, and a deliberately customized caller was refused without changes. The config presentation differed from the fixture in JSON formatting. The independent signed stale-review replay saw exact reviewed files before an outside change and refused the original Apply while preserving the concurrent edits.
- **Evidence class.** Exact installed signed app and prior exact-source evidence. EXACT-TREE-FOCUSED-REGRESSIONS.log (see private evidence archive) · [Run 46404104656, artifact 15370284794](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15370284794) · [Run 46406190119, artifact 15372148396](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372148396) · [Run 46409839920, artifact 15375617324](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409839920/artifacts/15375617324)
- **Remaining.** Complete symlink rejection and a genuinely interrupted signed initialization with exact recovery.
- **Environment or authority.** Hosted Apple Silicon, clean and conflicting fixture folders
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46321042636, artifact 15333819200](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46321042636/artifacts/15333819200) · [Run 46305009515, artifact 15327524130](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327524130) · [Run 46308323079, artifact 15328504061](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46308323079/artifacts/15328504061) · PACKAGED-CORE-FOCUSED.log (see private evidence archive) · [Run 46350014906, artifact 15346131222](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350014906/artifacts/15346131222)

### W11

**Configuration field catalog, help, search and validation** · **Partially tested** · Applicable.

- **Observed.** Exact-tree configuration discovery and input validation passed supported format, platform and field constraints.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Run the original configuration field catalog, ownership, search, help and unsupported-field variants in the signed app.
- **Environment or authority.** Hosted GUI; fixture configuration variants
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes if incorrect targets or secret-bearing forbidden fields can be written.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W12

**Config preview, file save, ignore and reload** · **Partially tested** · Applicable.

- **Observed.** The signed app opened the expected existing project and displayed its saved configuration. The exact signed metadata root journey separately cancelled the original config modal, verified no changes, then confirmed the root-only Apply and exact persisted scope with an isolated retained old-root draft.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860) · [Run 46409326380, artifact 15374647138](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374647138)
- **Remaining.** Verify the complete configuration field set, ignore changes and independent original reopen.
- **Environment or authority.** Hosted Apple Silicon, controlled config and ignore conflict copies
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W13

**Platform App ID and script/scheme settings** · **Partially tested** · Applicable.

- **Observed.** Exact-tree tests verified Android and iOS identity source ownership, refusal of ambiguous context and stale proposals, and protected dependencies.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Run the original signed UI review, exact save and reload of supported App IDs, schemes and scripts.
- **Environment or authority.** Hosted Apple Silicon, multi-target fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unintended identity or command changes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### W14

**Local version edit, review, save and quit/reopen** · **Fully tested** · Applicable.

- **Observed.** The signed app rejected an invalid build number, preserved project data on cancel, required the reviewed manual Save, wrote the exact version bytes, quit normally and reopened to the same saved value.
- **Evidence class.** Exact installed-app journey. [Run 46406728972, artifact 15375195575](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375195575)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46338006846, artifact 15341202033](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46338006846/artifacts/15341202033) · [Run 46338811194, artifact 15340784912](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46338811194/artifacts/15340784912) · [Run 46339447998, artifact 15342410445](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339447998/artifacts/15342410445)

### W15

**Store versions, paired allocations and import hosted evidence** · **Partially tested** · Applicable.

- **Observed.** Exact-tree paired Store inventory tests verified original roles, separate consent, no pair publication if either provider read or edit discard failed, and exact version reservation replay.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-APPLE-VERSION-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Run installed signed provider inventory, paired allocation and imported protected hosted evidence with authenticated sandbox read access.
- **Environment or authority.** Hosted signed app, existing scoped Play/ASC app identities, separate consent for allocations that write
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for supported live version workflows.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46343436523, artifact 15343666333](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343436523/artifacts/15343666333)

### W16

**Shared version counter, enrollment and future tags** · **Partially tested** · Applicable.

- **Observed.** Exact-tree shared counter, version enrollment and future tag tests covered authorized proposals, stale inputs, recovery and bounded original effect.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-APPLE-VERSION-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Verify controlled installed shared-counter operations, preserving separate authority for remote tags.
- **Environment or authority.** Private GitHub sandbox plus scoped Contents write for the target and explicit test authority
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled shared allocation write paths.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46343436523, artifact 15343666333](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343436523/artifacts/15343666333) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive) · EXACT-CORE-SETTINGS-AUTHORIZATION-REGRESSION.log (see private evidence archive)

### W17

**Overview task guidance and readback cards** · **Partially tested** · Applicable.

- **Observed.** Exact source setup overview tests verified task guidance and allowed state transitions.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Exercise those states through the original signed Overview with viable and refused projects.
- **Environment or authority.** Hosted signed GUI with state fixtures
- **Historical baseline.** P · Confirmed · priority Medium · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186)


## M

### M01

**Metadata native folder selection** · **Partially tested** · Applicable.

- **Observed.** Exact-tree project-path tests verified the native metadata-root picker protocol binds the intended field and original project and requires later save.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Select alternate and refused folder choices through the signed picker and verify exact persisted and canceled paths.
- **Environment or authority.** Hosted Apple Silicon with both platform roots
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes for outside-root writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### M02

**Android title edit and validation** · **Partially tested** · Applicable.

- **Observed.** The exact signed app opened the configured Android listing fixture, then the negative/cancel/save group stopped before exact title output was observed.
- **Evidence class.** Exact installed signed app. [Run 46406728972, artifact 15373567559](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15373567559)
- **Remaining.** Verify over-limit refusal, cancel, exact title save and reload on the signed app.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540) · [Run 46335576242, artifact 15339329972](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335576242/artifacts/15339329972) · [Run 46336841810, artifact 15340921484](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336841810/artifacts/15340921484)

### M03

**Other text fields, iOS metadata and locale isolation** · **Partially tested** · Applicable.

- **Observed.** The signed app retained a pending text draft independently of a changed configuration root. The dedicated locales test stopped before completing original locale and iOS text readback.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374647138](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374647138)
- **Remaining.** Verify supported iOS text fields, per-locale scope and exact committed bytes after reopen.
- **Environment or authority.** Hosted signed GUI with both store metadata fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for incorrect path or cross-locale overwrite.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46338811194, artifact 15341158623](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46338811194/artifacts/15341158623) · [Run 46339447998, artifact 15341452730](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339447998/artifacts/15341452730) · [Run 46347470974, artifact 15344562967](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347470974/artifacts/15344562967) · [Run 46348233247, artifact 15345456903](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348233247/artifacts/15345456903) · [Run 46349360734, artifact 15346046363](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349360734/artifacts/15346046363) · [Run 46350240662, artifact 15346870055](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350240662/artifacts/15346870055)

### M04

**Metadata image import, order and delete** · **Partially tested** · Applicable.

- **Observed.** Exact-tree image selection, edit, protocol and recovery regressions passed. The existing-image stage capacity regression preserved the project and enabled a fresh review. The installed signed app accepted an explicit existing-image Apply on the bounded APFS volume. It reported not_started, clean, both native and core settled, and filesystem_error. All original project files remained intact. The accessibility observer stopped before the authorized retry; its original screenshot confirmed the settlement. A separate installed batch confirmed canceled selection, explicit copy consent, byte-identical 1080×1920 PNG from a non-ASCII name, identical-file preservation, and unchanged source and Git index. The malformed-file visual readback did not complete. The native retry after freeing space completed with byte-identical output, preserved the destination mode and original source, and retained the committed state through a normal quit and reopen. The final fixture detach check failed with the reopened app still using the project. The exact signed app copied a genuine JPEG byte for byte and confirmed its dimensions, then reviewed a different source with the same basename and canceled without changing either source or the project. A separate cleanup replay preserved the existing file and detached the disposable APFS fixture normally. Its visual observer stopped before running the fresh retry in that session. A separate malformed-file batch retained originals but failed with an offscreen or nonactionable control before format refusal could be confirmed. The exact packaged Core also recovered an owned image transaction after deliberately stopping its original writer. The final exact installed replay passed the complete disk-pressure replacement subcase. It confirmed the original clean settlement, explicitly retried after freeing space, preserved file mode and source bytes, reopened and rechecked the durable output, then quit and detached the disposable volume normally. The final independent malformed PNG was refused by the original signed app, the review closed and the native picker became usable. All original project, source and index bytes were preserved.
- **Evidence class.** Exact installed signed app and prior exact-source evidence. EXACT-TREE-FOCUSED-REGRESSIONS.log (see private evidence archive) · [Run 46404104656, artifact 15371898154](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371898154) · SIGNED-APFS-SETTLEMENT-FIRST-ATTEMPT.json (see private evidence archive) · [Run 46404104656, artifact 15370284794](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15370284794) · [Run 46405405551, artifact 15372786642](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46405405551/artifacts/15372786642) · [Run 46406190119, artifact 15372298073](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372298073) · [Run 46407667499, artifact 15374890146](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46407667499/artifacts/15374890146) · [Run 46409839920, artifact 15375617324](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409839920/artifacts/15375617324) · EXACT-PACKAGED-CORE-DURABLE-RECOVERY.json (see private evidence archive) · [Run 46412492198, artifact 15376641159](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15376641159) · [Run 46417944024, artifact 15378565591](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46417944024/artifacts/15378565591)
- **Remaining.** Complete broad ordering, deletion and concurrent-edit variants on the signed app. The targeted selection and copy cases passed.
- **Environment or authority.** Hosted signed GUI and generated image fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unscoped write/delete or accepted invalid media.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46321042636, artifact 15333819200](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46321042636/artifacts/15333819200) · [Run 46322695800, artifact 15334432563](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46322695800/artifacts/15334432563) · [Run 46340848134, artifact 15342422872](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46340848134/artifacts/15342422872) · CORE-IMAGE-APFS-FROZEN.json (see private evidence archive) · CORE-IMAGE-APFS-PATCHED.json (see private evidence archive) · [Apdelrahman1911/mobile-release-kit/pull/110](https://github.com/Apdelrahman1911/mobile-release-kit/pull/110) · APFS-LOCAL-MEDIA-PREFLIGHT-3f24e626.log (see private evidence archive) · CORE-EXISTING-IMAGE-APFS-FROZEN.json (see private evidence archive) · CORE-EXISTING-IMAGE-APFS-PATCHED-3f24e626.json (see private evidence archive) · APFS-INTEGRATION-ANCESTRY-3f24e626.txt (see private evidence archive) · APFS-MEDIA-PRECHECK-TESTS-3f24e626.log (see private evidence archive) · [Actions run 46360021106, job 141690184383](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46360021106/job/141690184383) · [Actions run 46360021106, job 141705254098](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46360021106/job/141705254098)

### M05

**Saved Store-root configuration isolation** · **Partially tested** · Applicable.

- **Observed.** The signed app kept the original text draft in memory, safely canceled root changes, persisted a reviewed root-only configuration change and retained the old-root draft separately.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374647138](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374647138)
- **Remaining.** Verify locale list edits alongside an original image draft, read back exact bytes from both roots and reopen.
- **Environment or authority.** Hosted signed app, two locales and roots
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes for wrong-root writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46341665417, artifact 15342795968](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341665417/artifacts/15342795968)


## Vault and credential storage

### V01

**Vault initialization, cancel, lock and empty reopen** · **Partially tested** · Applicable.

- **Observed.** The signed application opened the fresh Vault workflow and confirmed discard left it uninitialized. A later control was not found before initialization, lock and reopen could be confirmed. The independent original path initialized a fresh empty Vault. Its later lock and reopen ran after adding a synthetic record, with exact ciphertext retained.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15371919662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371919662) · [Run 46406728972, artifact 15374823779](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374823779)
- **Remaining.** Confirm the full cancel, lock and reopen journey on the same empty signed app Vault.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46332242868, artifact 15338278836](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15338278836) · [Run 46336640105, artifact 15340982485](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336640105/artifacts/15340982485) · [Run 46347684432, artifact 15345023183](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347684432/artifacts/15345023183) · [Run 46349727670, artifact 15345887749](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15345887749) · [Run 46356572240, artifact 15348169833](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46356572240/artifacts/15348169833) · [Run 46357220383, artifact 15348579528](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46357220383/artifacts/15348579528) · [Run 46357747093, artifact 15348813286](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46357747093/artifacts/15348813286)

### V02

**Persist an unassigned synthetic profile revision** · **Fully tested** · Applicable.

- **Observed.** The exact signed app saved a separately reviewed synthetic profile revision, observed it as unassigned, verified mode 0600 and private ciphertext, and confirmed unchanged source and project. A later lock, unlock and reopen observed the identical revision unassigned with its exact ciphertext intact.
- **Evidence class.** Exact installed-app journey. [Run 46406728972, artifact 15374823779](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374823779)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46341439707, artifact 15342726218](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341439707/artifacts/15342726218) · [Run 46342490188, artifact 15343600037](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46342490188/artifacts/15343600037) · VAULT-SYNTHETIC-RECORD-OBSERVATION-46342490188.json (see private evidence archive) · [Run 46343285815, artifact 15342699380](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343285815/artifacts/15342699380) · [Run 46347684432, artifact 15345023183](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347684432/artifacts/15345023183)

### V03

**Profile assignment, lock, reopen and decrypt populated record** · **Partially tested** · Applicable.

- **Observed.** The original signed input review, separately approved assignment, lock and reopen preserved source and ciphertext. It reopened the same revision unassigned. The main continuation failed before carrying out the remaining reassessment and cancel steps. The independent third fresh profile run again confirmed exact assignment and preserved the original source. It stopped while waiting for the original Storage closed result.
- **Evidence class.** Exact installed-app subchecks. [Run 46406728972, artifact 15374823779](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374823779) · [Run 46406728972, artifact 15374704030](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374704030) · [Run 46412492198, artifact 15377452475](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15377452475)
- **Remaining.** Confirm post-reopen reassessment and canceled assignment leave the original record unassigned, with exact custody and output.
- **Environment or authority.** Hosted Apple Silicon and synthetic owned profile
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46347684432, artifact 15345023183](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347684432/artifacts/15345023183) · [Run 46348492732, artifact 15345651228](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348492732/artifacts/15345651228) · [Run 46349727670, artifact 15345887749](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15345887749) · [Run 46350720500, artifact 15345759698](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350720500/artifacts/15345759698)

### V04

**Memory-only credential session and secure entry** · **Partially tested** · Applicable.

- **Observed.** Exact-tree credential session tests verified private entry, status and retirement without secret surfacing. Installed provider pilots reached the protected entry boundary.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete a real generated secret input in a memory-only session, verify expected native results and zero retained contents after ordinary quit.
- **Environment or authority.** Hosted signed app with generated secrets
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326724253, artifact 15336538048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15336538048) · [Run 46326724253, artifact 15335998162](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335998162)

### V05

**Wrong Keychain owner, unavailable key and corruption** · **Partially tested** · Applicable.

- **Observed.** An exact hosted case closed a real fresh Vault, restricted its own disposable record mode and reached a closed storage result. The expected explicit reason was not read back, and the original fixture mode was restored in cleanup.
- **Evidence class.** Exact installed-app subchecks. [Run 46406728972, artifact 15374823779](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15374823779)
- **Remaining.** Verify the exact denial reason and preserved record with original reopen after permissions are restored. Exercise a separate approved missing-key or corrupted fixture.
- **Environment or authority.** Disposable macOS account and Keychain
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46348860324, artifact 15345996134](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348860324/artifacts/15345996134)

### V06

**Android upload key generate, import, fingerprint and reuse** · **Partially tested** · Applicable.

- **Observed.** Exact-tree existing upload-key and credential tests verified permission, fingerprint matching and scoped reuse fixtures. The exact installed run opened a fresh synthetic Vault and submitted the Android context, then reported upload-key creation unavailable.
- **Evidence class.** Exact installed-app subchecks and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46409326380, artifact 15377521133](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15377521133)
- **Remaining.** Complete the installed import, exact signing fingerprint and reuse. Generation remains conditional on enabled signed native support.
- **Environment or authority.** Hosted signed app, disposable keystore/local helper
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for local Android signing.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46348941441, artifact 15345368241](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348941441/artifacts/15345368241) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_upload_key.rs#L18](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_upload_key.rs#L18)

### V07

**Credential backup, recovery code and restore** · **Blocked** · Applicable.

- **Observed.** Outstanding prerequisite from the previous qualification. No retained candidate-bound assertion for this row. On the exact signed app with a new encrypted profile and current context, the unique Back up action was unavailable. The shipped ordinary backup gate is hard-disabled by `NATIVE_ANDROID_UPLOAD_KEY_BACKUP_QUALIFIED = false`. Backend-only backup tests do not qualify the disabled signed-app route. A current-context retry read the exact disabled Back up and Restore actions and their unavailable message, before an ordinary Quit. Vault ciphertext and project files were unchanged.
- **Evidence class.** External prerequisite / policy. [Run 46349360734, artifact 15344869732](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349360734/artifacts/15344869732) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_backup_desktop.rs#L9](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_backup_desktop.rs#L9) · [Run 46349727670, artifact 15345887749](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15345887749)
- **Remaining.** A later signed build must explicitly qualify and enable its native backup and restore route before an installed round trip is possible. No setting or alternate credentials can enable it in these bytes.
- **Environment or authority.** Hosted signed app and generated credentials
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for custody or destructive restore defects.
- **Previous signed candidate `511c6b6d`.** Blocked. [Run 46349360734, artifact 15344869732](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349360734/artifacts/15344869732) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_backup_desktop.rs#L9](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/credential_backup_desktop.rs#L9) · [Run 46349727670, artifact 15345887749](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15345887749)

### V08

**P12 and provisioning intake, authorize, rename and remove** · **Partially tested** · Applicable.

- **Observed.** Exact-tree credential provisioning assessment fixtures passed.
- **Evidence class.** Exact source regression. EXACT-TREE-MOBILE-STORE-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Exercise real installed picker intake, authorization, assign, use and disposal on the protected iOS sandbox.
- **Environment or authority.** Hosted signed app with existing sandbox signing material via protected input
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326724253, artifact 15336538048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15336538048) · [Run 46307390533, artifact 15328506816](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307390533/artifacts/15328506816)

### V09

**Dependency token, conditional Firebase files and provider credentials** · **Partially tested** · Applicable.

- **Observed.** Exact-tree private-input and workspace tests passed environment scoping, missing-input failure and iOS Firebase and Apple/ASC role separation.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-TRANSPORT-PRIVATE-INPUTS.log (see private evidence archive) · EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete the installed ephemeral dependency token, optional Firebase input and separate provider assignment with authorized disposable policy.
- **Environment or authority.** Private test dependency and scoped read token; any Firebase fixture separate
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for advertised private-credential workflows.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326724253, artifact 15335998162](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335998162) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845)


## Git and GitHub

### G01

**Local Git status, working diff and unchanged files** · **Partially tested** · Applicable.

- **Observed.** The signed app read the original refs and index before Stage. The signed read-only stock rerun failed while selecting the working diff. The post-Stage refresh never reenabled.
- **Evidence class.** Exact installed signed app. [Run 46404104656, artifact 15374105427](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15374105427)
- **Remaining.** Complete the original diff and refresh/recovery readback with unchanged refs and working tree.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662)

### G02

**Review, cancel, stage and unstage one path** · **Partially tested** · Applicable.

- **Observed.** Exact-tree Git staging and unstaging worker/transport regression fixtures passed. The signed app upheld disabled Stage before consent, canceled without changing the index, and then staged exact bytes. The original read/refresh control never re-enabled afterward. The independent signed Unstage fixture confirmed the original terminal outcome, empty staged diff, unchanged working bytes and HEAD, original refs and no retained lock.
- **Evidence class.** Exact installed signed app and prior exact-source evidence. EXACT-TREE-GIT-REGRESSIONS.log (see private evidence archive) · [Run 46404104656, artifact 15374105427](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15374105427) · [Run 46409033297, artifact 15375730047](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15375730047)
- **Remaining.** Repeat Stage to Unstage in the same app and project without a fresh fixture once original post-Stage refresh works.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46322793356, artifact 15334407980](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46322793356/artifacts/15334407980) · [Run 46323585091, artifact 15335297214](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46323585091/artifacts/15335297214)

### G03

**Index conflict, multi-path/binary and racing edits** · **Partially tested** · Applicable.

- **Observed.** Exact-tree Git local write and admission regression fixtures passed. An exact signed index-race case failed locator admission before it could exercise the racing edit.
- **Evidence class.** Exact source regression. EXACT-TREE-GIT-REGRESSIONS.log (see private evidence archive) · [Run 46409033297, artifact 15376203529](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376203529)
- **Remaining.** Exercise the signed multi-path/binary review, concurrent change refusal and exact index recovery.
- **Environment or authority.** Hosted app and disposable real Git repo
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for staging other than reviewed bytes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46340230779, artifact 15341663000](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46340230779/artifacts/15341663000) · GIT-MULTI-PATH-REVIEW-PENDING-46340230779.png (see private evidence archive)

### G04

**Local Git commit** · **Partially tested** · Applicable.

- **Observed.** Exact-tree UI tests verified local commit ownership, no implicit mutation and separate consent. The exact signed app preserved original refs, index and working bytes when local Commit was cancelled. The separately reviewed Start did not produce the expected original commit and its advertised terminal status was unobserved.
- **Evidence class.** Exact installed-app failure and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46409326380, artifact 15376319936](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15376319936)
- **Remaining.** Read back the exact original signed Commit SHA, parent, author, message and staged bytes and confirm cancel and stale refusal.
- **Environment or authority.** Hosted app and disposable repo
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unsafe commit scope.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46334995599, artifact 15340555012](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46334995599/artifacts/15340555012) · GIT-COMMIT-REVIEW-PENDING-46334995599.png (see private evidence archive)

### G05

**Initialize repository and inspect branches** · **Fully tested** · Applicable.

- **Observed.** The exact signed UI canceled local repository initialization without changes, then created only the reviewed empty Git metadata. It independently confirmed HEAD targets main, no index was created, the existing files were unchanged, and repeat initialization was refused. A separate original branch read listed and preserved existing refs.
- **Evidence class.** Exact installed-app journey. [Run 46409033297, artifact 15376057885](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376057885) · [Run 46409033297, artifact 15376120817](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376120817)
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes if a project or repo can be overwritten.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662) · [Run 46347768802, artifact 15344309861](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347768802/artifacts/15344309861) · [Run 46348492732, artifact 15345157909](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348492732/artifacts/15345157909)

### G06

**Switch, create and rename branches, upstream and fast-forward** · **Partially tested** · Applicable.

- **Observed.** Exact-tree Git branch rename and switch passed with the actual CLT Git on independent temporary repositories, including unchanged and different tip targets, stale and dirty refusal, original file preservation and target locks. An independent signed branch-create case read original refs and index, then stopped at an unavailable control and preserved the branch, refs and index. Independent signed rename and same-tip switch both read the exact original refs, reached review and consented Apply, then returned cleanup-unknown. The unchanged refs, HEAD, index and tracked files were independently verified. No fixed Git locks remained. The different-tip switch independently returned cleanup-unknown after the original consented Apply. HEAD, refs, index and fixed-lock absence were preserved. The standalone branch create replay cleared native selection and read exact original refs, then stopped at a missing branch control. HEAD, refs and index were unchanged. The final visible-field replay passed separate branch-create cancellation and approved creation. Only the reviewed ref was added at the exact original commit; HEAD stayed on main, index and tracked bytes stayed intact, and no fixed lock remained.
- **Evidence class.** Exact source regression. EXACT-TREE-GIT-REGRESSIONS.log (see private evidence archive) · [Run 46409033297, artifact 15375730047](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15375730047) · [Run 46409033297, artifact 15376120817](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376120817) · [Run 46409033297, artifact 15375146832](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15375146832) · [Run 46412492198, artifact 15375849831](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15375849831) · [Run 46413354123, artifact 15376527242](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46413354123/artifacts/15376527242) · [Run 46417944024, artifact 15377224688](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46417944024/artifacts/15377224688)
- **Remaining.** Resolve signed rename and same-tip/different-tip Switch cleanup-unknown. Qualify upstream, fast-forward and same-session recovery.
- **Environment or authority.** Hosted app with local and origin repos
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for ownership/ref corruption.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326545685, artifact 15336453086](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326545685/artifacts/15336453086) · [Run 46327559202, artifact 15336777047](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327559202/artifacts/15336777047) · [Run 46328802060, artifact 15337875464](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46328802060/artifacts/15337875464) · [Run 46329749672, artifact 15337373270](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46329749672/artifacts/15337373270) · [Run 46332533420, artifact 15338892755](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332533420/artifacts/15338892755) · [Run 46332533420, artifact 15339116296](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332533420/artifacts/15339116296) · GIT-SWITCH-LAYOUT-REFUSAL-46332533420.png (see private evidence archive) · [Run 46333840305, artifact 15339223201](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46333840305/artifacts/15339223201) · GIT-SWITCH-UNCONFIRMED-46333840305.png (see private evidence archive) · [Run 46350351978, artifact 15346421492](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350351978/artifacts/15346421492) · [Run 46350351978, artifact 15346780238](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350351978/artifacts/15346780238) · [Run 46354377039, artifact 15348130907](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46354377039/artifacts/15348130907) · CANONICAL-SOURCE-GIT-SWITCH-RENAME.log (see private evidence archive) · CURRENT-SOURCE-NATIVE-git_local.log (see private evidence archive) · CURRENT-SOURCE-NATIVE-GIT-CLT.log (see private evidence archive) · NATIVE-git_switch-REGRESSION-3f24e626.log (see private evidence archive) · NATIVE-git_rename-REGRESSION-3f24e626.log (see private evidence archive) · [Run 46360373220, artifact 15351386187](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360373220/artifacts/15351386187)

### G07

**GitHub PAT, repository select and disconnect** · **Partially tested** · Applicable.

- **Observed.** Exact-tree GitHub transport regression passed framing, non-echoing, pagination, rate and permission boundaries. The exact installed app reached the secure field but did not confirm token input or account readback. The same protected PAT independently returned HTTP 200 for account, repository, contents, Actions and pull requests. An independent installed observer verified the exact repository field and original connection status. The native PAT form was not available in that session.
- **Evidence class.** Exact source regression. EXACT-TREE-MOBILE-STORE-REGRESSIONS.log (see private evidence archive) · [Run 46404711136, artifact 15373136725](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15373136725) · [Actions run 46407463623, job 141809420333](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46407463623/job/141809420333) · [Run 46409326380, artifact 15374962569](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374962569)
- **Remaining.** Use the existing PAT for a signed-app exact repository and account read, then disconnect and confirm revocation.
- **Environment or authority.** Hosted signed app and existing sandbox PAT
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for advertised GitHub connection.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · [Run 46326724253, artifact 15335854822](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335854822) · [Run 46327948078, artifact 15336549509](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327948078/artifacts/15336549509) · [Run 46328613951, artifact 15337191289](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46328613951/artifacts/15337191289) · [Run 46329216021, artifact 15337587139](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46329216021/artifacts/15337587139) · [Run 46332434669, artifact 15339055754](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332434669/artifacts/15339055754) · [Run 46333116752, artifact 15339362024](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46333116752/artifacts/15339362024) · [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799)

### G08

**GitHub CLI authorization and native tool admission** · **Partially tested** · Applicable.

- **Observed.** The installed alternate GitHub CLI availability case stopped at a missing control before executable admission.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374962569](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374962569)
- **Remaining.** Submit a real app-reviewed account selected from the native supported GitHub CLI source using the existing protected sandbox access.
- **Environment or authority.** Hosted installed app, disposable user and admitted gh
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for enabled gh auth.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46336060892, artifact 15340846693](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336060892/artifacts/15340846693)

### G09

**GitHub App device flow and account switching** · **Blocked** · Applicable.

- **Observed.** Outstanding prerequisite from the previous qualification. The original signed app explicitly reported that its publisher has not configured the device-enabled GitHub OAuth App. Its sign-in-code action remained unavailable before and after read-only availability; no project change occurred.
- **Evidence class.** External prerequisite / policy. [Run 46336060892, artifact 15340846693](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336060892/artifacts/15340846693)
- **Remaining.** Provide the approved publisher OAuth configuration with device flow, then use a disposable authorized GitHub sign-in to test the original code, consent, account switching and revoke paths.
- **Environment or authority.** Registered GitHub App client and disposable permitted account
- **Historical baseline.** B · Confirmed · priority High · release gate Yes if enabled or documented as available.
- **Previous signed candidate `511c6b6d`.** Blocked. [Run 46336060892, artifact 15340846693](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46336060892/artifacts/15340846693)

### G10

**Create repository and set remote/upstream** · **Partially tested** · Applicable.

- **Observed.** Exact source GitHub setup and reviewed ownership tests verified proposal and refusal boundaries.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Exercise original disposable repository creation and exact remote/upstream readback only with authorized Desktop integration.
- **Environment or authority.** Dedicated principal with approved private repository create scope
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for active create/setup workflows.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive)

### G11

**Fetch authenticated repository** · **Partially tested** · Applicable.

- **Observed.** Exact-tree fetch tests exercised real temporary Git originals, blocked unsafe remote routes and preserved refs on refused results.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-GITHUB-BOUNDARIES-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Connect the authorized disposable GitHub repo through Desktop and verify authentic fetched refs, scoped consent and recovery.
- **Environment or authority.** Hosted signed app and scoped private Contents read
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for authenticated repository reliability.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### G12

**Push reviewed branch or new branch** · **Partially tested** · Applicable.

- **Observed.** Exact-tree push and new-branch suites verified reviewed ownership, stale-input denial and uncertain-acknowledgment recovery with disposable fixtures.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-GITHUB-BOUNDARIES-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Exercise reviewed remote push on the intended writable GitHub sandbox when Desktop PAT authorization is confirmed.
- **Environment or authority.** Private sandbox Contents write and narrowly authorized test refs
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled push.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### G13

**Workflow proposal, optional preview and refusal** · **Partially tested** · Applicable.

- **Observed.** The signed app showed all four read-only workflow paths and preserved the fixture. The bound screenshot carried the expected preflight byte count and SHA-256. The runner visual digest observer stopped before validating the other three. With native selection copy the exact external-testing path returned byte count 3090 and its exact expected digest. Three other per-file console observations failed uniqueness. The fixture remained unchanged throughout preview.
- **Evidence class.** Exact installed-app subchecks. [Run 46404104656, artifact 15372756032](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15372756032) · [Run 46408165003, artifact 15374128117](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408165003/artifacts/15374128117)
- **Remaining.** Verify all remaining exact rendered preview metadata, read-only preview dismissal and stale sampled plans.
- **Environment or authority.** Hosted app and pristine/customized repos
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unsafe workflow editing.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46341053700, artifact 15341894691](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341053700/artifacts/15341894691) · [Run 46342288134, artifact 15343325371](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46342288134/artifacts/15343325371) · [Run 46342900121, artifact 15343131292](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46342900121/artifacts/15343131292) · [Run 46343514198, artifact 15343521328](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343514198/artifacts/15343521328) · [Run 46344182594, artifact 15343248641](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46344182594/artifacts/15343248641) · [Run 46360186605, artifact 15350242424](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360186605/artifacts/15350242424) · [Run 46361333841, artifact 15350614331](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46361333841/artifacts/15350614331)

### G14

**Apply workflow files and recover interrupted write** · **Partially tested** · Applicable.

- **Observed.** Exact-tree workflow file edit regressions passed. The alternate native installed replay opened the fixture and exact project but timed out at proposal preview before Apply. The alternate installed replay canceled the actual write without changes, separately consented to Apply, verified all four exact caller file bytes, and refused a customized caller without changes. The exact packaged Core recovered the original workflow transaction following a real process interruption in a private fixture. The GUI recovery flow remains open.
- **Evidence class.** Exact installed-app subchecks and exact-tree regression. EXACT-TREE-FOCUSED-REGRESSIONS.log (see private evidence archive) · [Run 46404104822, artifact 15370249620](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104822/artifacts/15370249620) · [Run 46408165003, artifact 15374128117](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408165003/artifacts/15374128117) · EXACT-PACKAGED-CORE-DURABLE-RECOVERY.json (see private evidence archive)
- **Remaining.** Independently interrupt a signed write and verify original recovery and restoration. Verify other admitted partial or stale variants.
- **Environment or authority.** Hosted disposable APFS/source repo
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46343514198, artifact 15343521328](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343514198/artifacts/15343521328) · [Run 46344182594, artifact 15343248641](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46344182594/artifacts/15343248641) · [Run 46360186605, artifact 15350242424](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360186605/artifacts/15350242424)

### G15

**Repository settings, permissions, environments and inputs** · **Partially tested** · Applicable.

- **Observed.** Exact source remote settings tests verified scoped permission, revision changes and uncertain receipt handling.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Exercise original read and cancellation first. Any positive update needs a disposable repo and separately scoped administrative permission.
- **Environment or authority.** Least-privilege sandbox admin or constrained test control
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for active configuration writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-SETTINGS-AUTHORIZATION-REGRESSION.log (see private evidence archive) · EXACT-CORE-SETTINGS-CASE-SENSITIVE-APFS.log (see private evidence archive)

### G16

**GitHub activity and hosted evidence history** · **Partially tested** · Applicable.

- **Observed.** Exact-tree GitHub activity tests passed closed result and original identity checks under an inert provider.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-GITHUB-BOUNDARIES-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Read original Actions and release history through the authenticated installed app and prove cancellation and denied results.
- **Environment or authority.** Hosted signed app with Actions and Pull Requests read, seeded sandbox runs
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for incorrect authority or destinations.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### G17

**Nonpublishing preflight dispatch and retry** · **Partially tested** · Applicable.

- **Observed.** Exact-tree GitHub Actions retry tests verified reviewed retry correlation and refusal under an inert provider.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-GITHUB-BOUNDARIES-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Dispatch and inspect a safe nonpublishing workflow through authenticated Desktop and prove retry and original-job observation.
- **Environment or authority.** Sandbox Actions write for approved test workflows
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled dispatch/retry.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### G18

**PR creation, management and follow-up** · **Partially tested** · Applicable.

- **Observed.** Exact-tree GitHub PR tests verified original creation, management, result binding and refusal with an inert provider and retained journal.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-GITHUB-BOUNDARIES-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Exercise a disposable installed-app draft PR lifecycle with the actual scoped provider, retaining all output and authorization boundaries.
- **Environment or authority.** Sandbox Pull Requests write to disposable target
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled PR writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### G19

**Hosted candidate download and reimport** · **Partially tested** · Applicable.

- **Observed.** Exact source candidate download tests verified acknowledged attempt identity and protected artifact routes.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Download and reimport genuine evidence through connected Desktop, including refusal of a substituted attempt and altered media.
- **Environment or authority.** Sandbox Actions read and eligible test artifacts
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for custody or wrong-run acceptance.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339212034, artifact 15341676799](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339212034/artifacts/15341676799) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive)

### G20

**GitHub draft setup publication and mobile release lanes** · **Blocked** · Separate authority required: GitHub publishing or release lane.

- **Observed.** Outstanding prerequisite from the previous qualification. No release publication authorized for this qualification.
- **Evidence class.** External prerequisite / policy. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043)
- **Remaining.** Keep 0.2.13 unpublished. Any test of remote publishing needs separate disposable-release authority.
- **Environment or authority.** Disposable approved sandbox with scoped GitHub and provider role
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for active publication controls.
- **Previous signed candidate `511c6b6d`.** Blocked. [Run 46302897782, artifact 15326619043](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46302897782/artifacts/15326619043)


## Tools and environment

### T01

**Build tools requirements, platform and operation selector** · **Partially tested** · Applicable.

- **Observed.** Exact-tree requirements tests verified per-platform candidate requirements and conservative captures of the proposed tools.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Verify platform and operation selection and exact readiness update in the signed Build tools page.
- **Environment or authority.** Hosted Apple Silicon and test tool/config states
- **Historical baseline.** P · Confirmed · priority Medium · release gate No unless unsupported inputs are admitted.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15327738470](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327738470)

### T02

**Native Android source selection** · **Partially tested** · Applicable.

- **Observed.** Exact-tree discovery and identity tests verified eligible Android layout and manifest selection under supported and refused project structures.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Select actual Android native inputs in the installed app and verify custody, cancellation and reset.
- **Environment or authority.** Hosted Apple Silicon with verified licensed JDK/SDK/Gradle fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for a path substitution or unadmitted tool.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15327738470](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327738470) · [Run 46326518300, artifact 15336765186](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46326518300/artifacts/15336765186)

### T03

**Android tool preparation, helper installation and activation** · **Partially tested** · Applicable.

- **Observed.** The installed app passed Android private admission and native Android policy readback. Its helper case stopped at a missing control. The native XCTest path observed no pending System Settings approval and did not confirm registration.
- **Evidence class.** Exact installed-app subchecks. [Run 46408317500, artifact 15373833481](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46408317500/artifacts/15373833481) · [Run 46404104656, artifact 15374092696](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15374092696)
- **Remaining.** Complete the original reviewed helper operation, prove registration and activation, then verify the installed tool path and safe cleanup.
- **Environment or authority.** Qualifying Apple Silicon host with disposable tools and normal helper authorization
- **Historical baseline.** B · Confirmed · priority Critical · release gate Yes for native Android support.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326518300, artifact 15336765186](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46326518300/artifacts/15336765186) · [Run 46349727670, artifact 15346012011](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15346012011) · [Run 46354377039, artifact 15348101229](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46354377039/artifacts/15348101229) · [Run 46355716744, artifact 15347698431](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46355716744/artifacts/15347698431) · [Run 46356222088, artifact 15347969546](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46356222088/artifacts/15347969546) · CURRENT-SOURCE-ANDROID-NATIVE-SERVICE.log (see private evidence archive) · FROZEN-ANDROID-HELPER-INVENTORY.json (see private evidence archive) · [Run 46360186605, artifact 15350545639](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360186605/artifacts/15350545639) · [Run 46360922206, artifact 15350304988](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360922206/artifacts/15350304988)

### T04

**iOS native tool diagnostics** · **Partially tested** · Applicable.

- **Observed.** The exact signed diagnostics journey confirmed the stock hosted host used Xcode 26.6 build 17F113. The original diagnostics control failed before a complete report.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374343080](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374343080)
- **Remaining.** Confirm complete supported tool diagnostics under Apple-supplied, admitted Xcode and verify the refused unsupported variants.
- **Environment or authority.** Hosted macOS with trusted full Xcode and controlled path variants
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if valid Xcode is refused reproducibly or untrusted Xcode admitted.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15327738470](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327738470) · [Run 46348860324, artifact 15345706787](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348860324/artifacts/15345706787)

### T05

**Offline local checks and original result** · **Partially tested** · Applicable.

- **Observed.** Exact-tree offline preflight tests passed closed scope and original result protocol checks.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Run the original signed offline checks and verify the exact retained result and project invariance.
- **Environment or authority.** Hosted app and trusted disposable project commands
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for wrong inputs or incorrect result.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186)

### T06

**Local Android unsigned build and owned output** · **Partially tested** · Applicable.

- **Observed.** The installed Android operation exposed its original history review, required explicit consent, and accepted Start plus status refresh. The native test ended before the Android artifact was produced.
- **Evidence class.** Exact installed-app subchecks. [Run 46408317500, artifact 15373833481](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46408317500/artifacts/15373833481)
- **Remaining.** Complete original local unsigned build, bind the output to the reviewed sandbox source, and validate actual APK and AAB contents.
- **Environment or authority.** Hosted signed app with prepared tools and disposable Android project
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes for core Android workflow.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326518300, artifact 15336765186](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46326518300/artifacts/15336765186) · ANDROID-STANDALONE.json (see private evidence archive)

### T07

**Local Android signing, artifact validation and reimport** · **Partially tested** · Applicable.

- **Observed.** The protected-main Linux Store and packaging contract job passed the Android upload-validation and registered-tool tests. The exact packaged Core verified the sandbox-signed AAB structure, manifest, signer and signature, refused wrong-signer and malformed variants, and preserved originals. The platform signing tools corroborated the signed APK identity and rejected the malformed APK.
- **Evidence class.** Exact packaged Core and signature tools. [Actions run 46378388428, job 141711296046](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46378388428/job/141711296046) · EXACT-PACKAGED-CORE-ANDROID-REIMPORT.json (see private evidence archive)
- **Remaining.** Exercise the installed Android signed build and exported APK/AAB, verify genuine signatures and confirm changed bytes fail reimport.
- **Environment or authority.** Hosted signed app plus existing disposable keystore and toolchain
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326518300, artifact 15336765186](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46326518300/artifacts/15336765186) · ANDROID-STANDALONE.json (see private evidence archive)

### T08

**Android build cancel, restart and output recovery** · **Partially tested** · Applicable.

- **Observed.** Exact source Android controller tests verified cancellation, retirement and original terminal boundaries.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete a real installed Android build start, cancellation and recovery under admitted signed helpers.
- **Environment or authority.** Hosted signed app with bounded Android fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for leaks, corruption or treating partial output as signed.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46349727670, artifact 15346012011](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349727670/artifacts/15346012011) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### T09

**Unsigned iOS archive with versioned SDK alias** · **Partially tested** · Applicable.

- **Observed.** Exact source archive tests covered readback, bounded archive intent and supported original owner transitions. The exact signed Desktop on the alternate pinned Xcode host exposed the original unsigned archive review, required separate consent and invoked exactly one archive. The expected structurally checked output was never observed. The checksum-bound signed screen confirmed that the archive finished refused with runtime-unavailable on the pinned Xcode host.
- **Evidence class.** Exact installed-app subchecks and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46409326380, artifact 15377171425](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15377171425) · SIGNED-IOS-ARCHIVE-REFUSAL-SCREEN.json (see private evidence archive)
- **Remaining.** Diagnose the signed archive runtime admission after separate consent without loosening its checks. Complete original archive, byte-level inspection and cleanup.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15327738470](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327738470) · IOS-UNSIGNED-ARCHIVE.json (see private evidence archive) · [Run 46350177999, artifact 15346316097](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350177999/artifacts/15346316097) · [Run 46351134527, artifact 15346397432](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/artifacts/15346397432) · [Actions run 46351134527, job 141624687729](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/job/141624687729) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807)

### T10

**iOS archive cancellation, restart and missing/substituted SDK** · **Partially tested** · Applicable.

- **Observed.** Exact source iOS archive tests covered original cancellation and refusal of stale or unavailable inputs.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run original cancellation, relaunch and recovery using a known supported Xcode and controlled SDK variants.
- **Environment or authority.** Hosted signed app, real Xcode and controlled disposable variants
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unsafe SDK acceptance or incomplete work accepted.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46349537893, artifact 15345448898](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349537893/artifacts/15345448898) · [Run 46350177999, artifact 15346316097](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350177999/artifacts/15346316097) · [Run 46351134527, artifact 15346397432](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/artifacts/15346397432) · [Actions run 46351134527, job 141624687729](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/job/141624687729) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807)

### T11

**Prepare protected Xcode and inspect original owner** · **Partially tested** · Conditional: no separate Prepare Xcode companion is in the frozen distribution.

- **Observed.** Exact-tree Apple preparation and companion contracts passed controlled temporary fixture and static ownership/pinning checks with two platform-gated skips recorded. The separately pinned hosted Xcode lane reached original reviewed Desktop archive invocation. No completed archive or signed companion restoration was verified. The checksum-bound signed screen confirmed that the archive finished refused with runtime-unavailable on the pinned Xcode host.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-MAINTENANCE-XCODE-CONTRACTS.log (see private evidence archive) · [Run 46409326380, artifact 15377171425](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15377171425) · SIGNED-IOS-ARCHIVE-REFUSAL-SCREEN.json (see private evidence archive)
- **Remaining.** Run an actual supported Apple-supplied root-owned Xcode 26.3 in a disposable profile. Fetch the official companion only from a bound validation artifact if needed.
- **Environment or authority.** Clean hosted/physical Mac with full Xcode and separate signed companion if advertised
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if ordinary users lack a supported setup path.
- **Previous signed candidate `511c6b6d`.** Partially tested. VERIFIED-MEDIA.json (see private evidence archive) · [Run 46305009515, artifact 15327738470](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15327738470) · [Actions run 46289878401](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46289878401) · [Run 46348860324, artifact 15345706787](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348860324/artifacts/15345706787) · [Run 46350177999, artifact 15346316097](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46350177999/artifacts/15346316097) · [actions/runner-images/blob/main/images/macos/macos-26-arm64-Readme.md](https://github.com/actions/runner-images/blob/main/images/macos/macos-26-arm64-Readme.md) · [Run 46351134527, artifact 15346397432](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/artifacts/15346397432) · [Actions run 46351134527, job 141624687729](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46351134527/job/141624687729) · [Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807](https://github.com/Apdelrahman1911/mobile-release-kit/blob/511c6b6d11e88f7aacc290b5df3d13d46da372f9/desktop/src-tauri/src/installed_runtime_macos.rs#L807)

### T12

**Local iOS distribution signing and IPA export** · **Partially tested** · Applicable.

- **Observed.** The exact packaged Core signed and exported an IPA with the authorized sandbox P12 and provisioning profile. Archive correspondence and signing-material cleanup passed. The exact signed Desktop selected and admitted an authorized Apple signing file through its native picker. Assignment stopped before the consented archive or IPA export. The checksum-bound signed screen confirmed that the archive finished refused with runtime-unavailable on the pinned Xcode host.
- **Evidence class.** Exact standalone packaged Core. [Run 46404711136, artifact 15370094958](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15370094958) · [Run 46404711136, artifact 15373785139](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15373785139) · SIGNED-IOS-ARCHIVE-REFUSAL-SCREEN.json (see private evidence archive)
- **Remaining.** Resolve installed archive runtime admission and original protected signing assignment. Verify actual signed export from Desktop after separately scoped review.
- **Environment or authority.** Hosted Apple Silicon/Xcode and existing sandbox P12, profile and password via protected input
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46307390533, artifact 15328506816](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307390533/artifacts/15328506816) · [Run 46326724253, artifact 15336538048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15336538048) · [Run 46327948281, artifact 15336787732](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327948281/artifacts/15336787732)

### T13

**Reimport IPA and reconcile Apple signing interruption** · **Partially tested** · Applicable.

- **Observed.** Exact-tree standalone IPA validator regressions passed, including archive boundary and integrity cases. The exact packaged Core accepted the genuine signed IPA and refused three changed IPA cases and three changed profile cases. Signer, structure, entitlements and profile passed after reimport.
- **Evidence class.** Exact packaged Core and exact source regression. EXACT-TREE-FOCUSED-REGRESSIONS.log (see private evidence archive) · [Run 46404711136, artifact 15370094958](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15370094958)
- **Remaining.** Reimport genuine signed and altered IPA from the installed desktop after a sandbox Xcode signing/export run.
- **Environment or authority.** Hosted Xcode with existing sandbox signing identity and generated artifacts
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46307390533, artifact 15328506816](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307390533/artifacts/15328506816) · [Run 46326724253, artifact 15336538048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15336538048)

### T14

**Artifact and evidence picker, inspection and original custody** · **Partially tested** · Applicable.

- **Observed.** Exact-tree artifact inspection fixtures passed byte-level and source-custody checks. The signed app selected the real signed fixture and reached consented Run. Its terminal owner displayed protocol-error without an accepted report. The test verified exact input and project preservation.
- **Evidence class.** Exact installed-app failure and exact-tree regression. EXACT-TREE-MOBILE-STORE-REGRESSIONS.log (see private evidence archive) · [Run 46404104656, artifact 15373498934](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15373498934)
- **Remaining.** Diagnose the original protocol error before accepting an Inspector report. Repeat genuine and altered IPA/APK/AAB and evidence readback via the installed picker.
- **Environment or authority.** Hosted app, real artifact fixtures and mutated copies
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for accepting misidentified or unverified binaries.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46335665373, artifact 15341085593](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335665373/artifacts/15341085593) · [Run 46307390533, artifact 15328506816](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307390533/artifacts/15328506816)

### T15

**Results, local release history and rehearsal** · **Partially tested** · Applicable.

- **Observed.** The exact installed Android journey opened the history fixture, observed explicit consent retirement and invoked original status refresh. A terminal release-history output was not confirmed. The original Android enrollment consent was sent and the original history genesis was observed, with unchanged project and original status refresh. The later action menu did not become usable.
- **Evidence class.** Exact installed-app subchecks. [Run 46408317500, artifact 15373833481](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46408317500/artifacts/15373833481) · [Run 46409326380, artifact 15374343080](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374343080)
- **Remaining.** Confirm the original terminal output and persistence, then exercise local release history and rehearsal with real results.
- **Environment or authority.** Hosted app and persisted sandbox evidence
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for authority from stale/foreign receipts.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326518300, artifact 15336765186](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46326518300/artifacts/15336765186) · [Run 46327336298, artifact 15337490125](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46327336298/artifacts/15337490125) · [Run 46328087805, artifact 15337226112](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46328087805/artifacts/15337226112) · [Run 46332533420, artifact 15338414272](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332533420/artifacts/15338414272)


## Android, iOS and Store operations

### A01

**Apple Bundle ID lookup and registration** · **Partially tested** · Applicable.

- **Observed.** Exact source Bundle ID workflow tests verified closed sandbox-app identity and explicit original read boundaries.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Use the existing protected Apple key through working desktop assignment for the exact read. Registration writes need distinct scoped authority.
- **Environment or authority.** Existing sandbox read credential; separate scoped Certificates, Identifiers & Profiles authorization for write
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for exposed registration writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326724253, artifact 15335998162](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335998162) · [Run 46327948281, artifact 15336961924](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327948281/artifacts/15336961924) · [Actions run 45964016679, job 140388282553](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/45964016679/job/140388282553)

### A02

**Apple distribution key, CSR and certificate setup** · **Partially tested** · Applicable.

- **Observed.** Exact source distribution-key and certificate protocols passed ownership, review and retained candidates.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Verify actual scoped key and certificate journey, cancellation and recovery. An issuance or revocation write needs separate approved authority.
- **Environment or authority.** Hosted signed GUI; existing fixture for offline, scoped Apple Developer permission and explicit permission for create/revoke
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled credential issuance.
- **Previous signed candidate `511c6b6d`.** Partially tested. EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive)

### A03

**Apple provisioning profiles and original recovery** · **Partially tested** · Applicable.

- **Observed.** The protected sandbox real provisioning profile and P12 passed in the exact packaged Core. Three altered profile cases were refused.
- **Evidence class.** Exact standalone packaged Core. [Run 46404711136, artifact 15370094958](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15370094958)
- **Remaining.** Verify the installed picker, native assignment and recovery using the same sandbox material.
- **Environment or authority.** Hosted signed app and existing Apple sandbox, explicit profile-write authorization only if needed
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes for enabled signing/recovery.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46307390533, artifact 15328506816](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307390533/artifacts/15328506816) · [Run 46326724253, artifact 15336538048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15336538048)

### A04

**App Store Connect account and version lookup** · **Partially tested** · Applicable.

- **Observed.** The exact signed desktop opened the sandbox project and read its saved version. Keep and assign was reached. The original consented authenticated read did not complete and project bytes stayed intact.
- **Evidence class.** Exact installed signed app. [Run 46404711136, artifact 15371419625](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404711136/artifacts/15371419625)
- **Remaining.** Confirm native provider credential assignment and authenticate a scoped App Store Connect read.
- **Environment or authority.** Existing sandbox ASC read key with app-scoped access, hosted signed GUI
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for supported live Apple reads.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46326724253, artifact 15335998162](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335998162) · [Actions run 45964016679, job 140388282553](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/45964016679/job/140388282553)

### A05

**Google Play federation, read and denied identities** · **Partially tested** · Applicable.

- **Observed.** The protected Play identifiers matched. The exact signed desktop replay stopped in disposable-project selection before keyless setup or account read. Previous provider WIF passed separately. The existing GitHub OIDC federation independently returned HTTP 200 for four tracks, zero releases, and HTTP 204 for discard of the uncommitted read edit.
- **Evidence class.** Exact installed signed app. [Run 46405119070, artifact 15372270710](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46405119070/artifacts/15372270710) · [Actions run 46407463623, job 141809419788](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46407463623/job/141809419788)
- **Remaining.** Confirm signed-app hosted WIF setup. Local app reads require an approved compatible credential path or a reviewed local keyless implementation.
- **Environment or authority.** Owner removes broader Admin for sandbox SA or supplies separately scoped service account, preserves only sandbox read grant; disposable runner
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for least-privilege integration assurance.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · [Run 46327001518, artifact 15337025381](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327001518/artifacts/15337025381) · [Run 46327951894, artifact 15337565789](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46327951894/artifacts/15337565789) · PACKAGED-PLAY-LOCAL-AUTH-BOUNDARY.json (see private evidence archive) · [Run 46332437931, artifact 15338169237](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332437931/artifacts/15338169237)

### A06

**Store local prepare, preflight and release readiness** · **Partially tested** · Applicable.

- **Observed.** Exact-tree local Store prepare and stage wire tests passed. The installed original Store action refused a CLI grant without prior native review.
- **Evidence class.** Exact source regression. EXACT-TREE-MOBILE-STORE-REGRESSIONS.log (see private evidence archive) · [Run 46409326380, artifact 15374962569](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374962569)
- **Remaining.** Verify installed-app preflight and permitted read-only release readiness with the authorized sandbox identities.
- **Environment or authority.** Hosted signed app, existing scoped read credentials and sandbox apps
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for supported preflight.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46307833256, artifact 15329871065](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46307833256/artifacts/15329871065) · [Run 46326724253, artifact 15335998162](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46326724253/artifacts/15335998162) · [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845)

### A07

**Store candidate upload, external testing and production staging** · **Blocked** · Separate authority required: Store submission or rollout.

- **Observed.** Outstanding prerequisite from the previous qualification. Store upload, external testing and production submission were excluded from the current nonpublishing authorization.
- **Evidence class.** External prerequisite / policy. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845)
- **Remaining.** Separately authorize one isolated exact sandbox operation before any Store write or submission.
- **Environment or authority.** Explicit disposable provider authorization and minimum stage-specific app role; no permissions on real releases
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for active documented store write lanes.
- **Previous signed candidate `511c6b6d`.** Blocked. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845)

### A08

**Store reconcile, failed/ambiguous attempts and cleanup** · **Partially tested** · Applicable.

- **Observed.** Exact-tree Store recovery tests retained original authenticated results, reconciled without a second write and refused substituted evidence.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive)
- **Remaining.** Exercise the original signed Store reconciliation and cleanup using permitted sandbox operations.
- **Environment or authority.** Provider sandbox with known original operation, authorized role for write path; offline fake for safe fault injection
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for false finality or unintended remote mutation.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845)


## Installed CLI and delegation

### C01

**Installed CLI binary identification and command roster** · **Fully tested** · Applicable.

- **Observed.** The signed app installed the native mrk CLI and produced the expected protocol version. The package inventory matched the individually signature-verified mrk binary. That binary exposed 111 help entries and 41 capability sections and rejected unknown command and option input with exit 2 and a fixed error that preserved the submitted synthetic value's privacy.
- **Evidence class.** Exact installed CLI and exact packaged binary. [Run 46408713046, artifact 15372998048](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46408713046/artifacts/15372998048) · EXACT-PACKAGED-CLI-ROSTER.json (see private evidence archive)
- **Historical baseline.** P · Confirmed · priority Low · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. PACKAGE-CLI-READBACK.json (see private evidence archive)

### C02

**CLI READ default denial, explicit grant and revoke** · **Fully tested** · Applicable.

- **Observed.** The exact signed CLI denied default READ twice. The original app granted only the selected project through its explicit one-hour control. Separate original revoke removed that permission and the exact observe, requests, Android tooling, repository and operation calls returned access_denied with project bytes unchanged.
- **Evidence class.** Exact installed-app journey. [Run 46406190119, artifact 15372881762](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372881762) · [Run 46404104656, artifact 15371338860](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371338860) · [Run 46409326380, artifact 15376714298](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15376714298)
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662)

### C03

**CLI scoped observations and history summaries** · **Partially tested** · Applicable.

- **Observed.** The exact installed CLI returned valid status and project observations after scoped grant. The delegated Prepare failure later denied the READ observations. The independent exact CLI case verified seven closed reads, the exact saved configuration byte count and digest, historical-only Android and Git readbacks, and refused foreign, malformed, mutating and revoked requests. The genuine history roster was empty.
- **Evidence class.** Exact installed-app subchecks. [Run 46406190119, artifact 15372881762](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372881762) · [Run 46404104656, artifact 15370284794](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15370284794) · [Run 46409326380, artifact 15376714298](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15376714298)
- **Remaining.** Exercise original history and operation detail readback, redaction, account and project boundaries and denied scenarios independently.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46335576242, artifact 15341275216](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335576242/artifacts/15341275216)

### C04

**CLI grant expiry, process identity and reconnect** · **Fully tested** · Applicable.

- **Observed.** Exact-tree CLI READ tests verified lease expiry, owned-process and reconnect boundaries in controller fixtures. The same original signed app process held a real 3597.089-second remaining grant. After 3597.178 monotonic seconds the installed CLI returned exit 4 access_denied and the exact project was unchanged. The separate original restart test proved a new signed process and service identity, denied the old lease and request binding, authorized a fresh scoped grant, and revoked it with the fixture unchanged.
- **Evidence class.** Exact installed-app journeys. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46406728972, artifact 15376699156](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15376699156) · [Run 46409326380, artifact 15378123837](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15378123837)
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if authority persists after expiry.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46335576242, artifact 15341275216](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335576242/artifacts/15341275216) · [Run 46337826591, artifact 15341122057](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46337826591/artifacts/15341122057) · [Run 46338583141, artifact 15343428285](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46338583141/artifacts/15343428285) · [Run 46347684432, artifact 15344479663](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347684432/artifacts/15344479663) · [Run 46348657298, artifact 15345561806](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348657298/artifacts/15345561806)

### C05

**Foreground CLI history and exact single-operation details** · **Partially tested** · Applicable.

- **Observed.** Exact source foreground history tests covered consent, original history owner and refused observations.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Read real exact installed signed history and operation details before and after clean close and restart.
- **Environment or authority.** Hosted app and seeded admitted history
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes if foreign history becomes accessible.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46335576242, artifact 15341275216](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46335576242/artifacts/15341275216)

### C06

**CLI configuration and initialization prepare/apply** · **Partially tested** · Applicable.

- **Observed.** Exact source delegated configuration and initialization tests covered separate review, drift and intent boundaries.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Verify real CLI Prepare, Desktop review, separate Apply, and exact files through the installed app.
- **Environment or authority.** Hosted signed app and disposable project
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if enabled.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C07

**CLI app identity proposal and original start** · **Partially tested** · Applicable.

- **Observed.** Exact source identity delegation tests covered original request, selected project and separate operation approval.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run the real signed CLI proposal/decline and independently consented original Start.
- **Environment or authority.** Hosted app and disposable platform projects
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for unauthorized files or identity changes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46340539428, artifact 15342561548](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46340539428/artifacts/15342561548)

### C08

**CLI local checks and tool setup** · **Partially tested** · Applicable.

- **Observed.** Exact source tool setup and local checks tests covered one-use approvals and unresolved outcomes.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run a genuine reviewed local check through the signed CLI, then separate tool setup and observed cleanup.
- **Environment or authority.** Hosted installed app with tools/local fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if permission boundary leaks.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C09

**CLI Android build, credentials and upload-key actions** · **Partially tested** · Applicable.

- **Observed.** Exact source Android delegation tests covered original review, bounded consent and unsafe reuse refusal.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete real authorized Android build, credential or upload-key operations via signed CLI and original Desktop.
- **Environment or authority.** Hosted signed app, disposable approved helper/tools and key
- **Historical baseline.** P · Confirmed · priority High · release gate Yes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C10

**CLI iOS archive, signing and recovery** · **Partially tested** · Applicable.

- **Observed.** Exact source iOS archive delegation and iOS recovery tests verified original scope and no implicit start.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run signed CLI iOS preparation and separately consented build or recovery with eligible Xcode and sandbox material.
- **Environment or authority.** Hosted signed app with Xcode and disposable Apple material
- **Historical baseline.** P · Confirmed · priority High · release gate Yes if enabled.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C11

**CLI local Git index, commit and repository actions** · **Partially tested** · Applicable.

- **Observed.** Exact source CLI Git index, commit and repository permissions passed delegated scope and distinct native approval fixtures.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Execute the real signed CLI through exact one-owner review and independent Stage, Commit and branch readback.
- **Environment or authority.** Hosted signed app disposable local repo
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for scope error.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C12

**CLI remote Git and GitHub actions** · **Partially tested** · Applicable.

- **Observed.** Exact source remote Git and GitHub CLI permission tests verified scope, stale data and distinct side-effect authorization.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete real signed remote operation after installed provider authentication and confirmed scope.
- **Environment or authority.** Sandbox Contents/Actions permissions only for explicitly approved actions
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled mutation paths.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C13

**CLI metadata text and image access** · **Partially tested** · Applicable.

- **Observed.** Exact source text and image delegation tests verified original contexts and separate Apply authority.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run genuine signed CLI text and image access, review and exact filesystem readback.
- **Environment or authority.** Hosted signed app and image/text fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for mutation safety.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C14

**CLI version edit, reserve and future tag** · **Partially tested** · Applicable.

- **Observed.** Twenty-three Rust service tests and four owner state tests passed, covering original Prepare stages, grant and revocation, late cleanup and separate Apply authority. The native installed replay opened the original signed app and bound the project, then timed out before confirming the READ grant. No Prepare result was obtained in that route. The exact signed CLI granted READ and accepted Prepare, then changed from Opening to unknown after publishing the checkout. Review was absent, CLI status was denied and the saved file was byte-identical. The isolated installed rerun again reached Opened, then denied Version Prepare status and every READ request. The same Desktop PID, socket and descriptor inode remained, and the version file stayed unchanged. The independently read signed screen reported effect not_started, journal not_created, native finality unknown, and reason cancelled.
- **Evidence class.** Exact installed signed app and exact source regression. EXACT-TREE-DELEGATED-VERSION-REGRESSIONS.log (see private evidence archive) · EXACT-TREE-DESKTOP-VERSION-STATE-REGRESSIONS.log (see private evidence archive) · [Run 46404104822, artifact 15370249620](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104822/artifacts/15370249620) · [Run 46404104656, artifact 15370284794](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15370284794) · [Run 46406190119, artifact 15372881762](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372881762) · SIGNED-CLI-PREPARE-SCREEN-READBACK.json (see private evidence archive)
- **Remaining.** Diagnose the native owner-to-Prepare transition and service READ fence on the original scoped request. Preserve explicit separate Save authority and verify real review, read, and revocation after correction.
- **Environment or authority.** Hosted app, separate sandbox ref/provider permission for live reserve/tag
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for wrong version or ref mutation.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46321042648, artifact 15333969519](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46321042648/artifacts/15333969519) · [Run 46339637294, artifact 15342176272](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339637294/artifacts/15342176272) · [Run 46341053700, artifact 15341894691](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341053700/artifacts/15341894691) · [Run 46349403771, artifact 15345797027](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46349403771/artifacts/15345797027) · [Run 46354377039, artifact 15348490198](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46354377039/artifacts/15348490198) · [Run 46354912497, artifact 15348101842](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46354912497/artifacts/15348101842) · CURRENT-SOURCE-DELEGATED-VERSION-RENDERER.log (see private evidence archive) · CURRENT-SOURCE-DELEGATED-VERSION-RUST-1.98.1.log (see private evidence archive) · [Run 46355378437, artifact 15348366812](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46355378437/artifacts/15348366812) · [Run 46356037240, artifact 15348487920](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46356037240/artifacts/15348487920) · CURRENT-SOURCE-DELEGATED-VERSION-NATIVE-ALL.log (see private evidence archive) · [Run 46356491680, artifact 15348965086](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46356491680/artifacts/15348965086) · [Run 46357151544, artifact 15349450274](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46357151544/artifacts/15349450274) · [Run 46360186605, artifact 15351116053](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46360186605/artifacts/15351116053) · SIGNED-CLI-VERSION-RETAINED-DESKTOP-OUTCOME-46360186605.png (see private evidence archive)

### C15

**CLI workflow edits and local result history delegation** · **Partially tested** · Applicable.

- **Observed.** Exact source delegated workflow and local history tests verified original request tracking and approval retention.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Complete the signed CLI’s independent workflow and history start with exact terminal readback.
- **Environment or authority.** Hosted app with disposable caller files and receipt fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for scoped mutation.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339074587, artifact 15341436556](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339074587/artifacts/15341436556)

### C16

**CLI Store stage and Play cleanup** · **Partially tested** · Applicable.

- **Observed.** The exact signed app refused a Store CLI grant without separately reviewed original native consent.
- **Evidence class.** Exact installed-app subchecks. [Run 46409326380, artifact 15374962569](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15374962569)
- **Remaining.** Run the consented read and authorized temporary edit cleanup in the existing sandbox when Desktop Play authentication is supported.
- **Environment or authority.** Approved sandbox provider app and stage-specific role
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for enabled Store actions.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46343436523, artifact 15343666333](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343436523/artifacts/15343666333)

### C17

**Automation review inbox and attention routing** · **Partially tested** · Applicable.

- **Observed.** Exact source tests covered owned request discovery, native review routing and original consent or cancel boundaries. The exact installed signed CLI read the closed request list while scoped. The installed Automation-inbox replay failed locator admission before confirming the active native row.
- **Evidence class.** Exact installed-app subchecks and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46409326380, artifact 15377738015](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15377738015)
- **Remaining.** Observe the genuine signed Automation inbox, route to the original request and confirm terminal Owner settlement.
- **Environment or authority.** Hosted app and disposable CLI operation fixtures
- **Historical baseline.** P · Confirmed · priority Medium · release gate Yes if an attention action grants or starts work by itself.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46340539428, artifact 15342561548](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46340539428/artifacts/15342561548)


## R

### R01

**Saved-version interruption and original Inspect/recovery** · **Partially tested** · Applicable.

- **Observed.** The original signed manual version journey confirmed exact cancellation, original Save and durable readback after quit. A second APFS fixture reported a disk-full error from its filler with 642 blocks still available. The separately authorized tiny version file changed before the intended rejection assertion, so that result does not establish that the version Save itself got ENOSPC. The exact packaged Core and bundled Python passed real process-interruption tests at four transaction boundaries and recovered the original saved-version journal. They also passed two plan capacity-failure paths.
- **Evidence class.** Exact installed-app subchecks. [Run 46406728972, artifact 15375195575](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375195575) · [Run 46406728972, artifact 15375025584](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375025584) · EXACT-PACKAGED-CORE-DURABLE-RECOVERY.json (see private evidence archive)
- **Remaining.** Trigger an actual interrupted Save and separately inspect, review and complete any eligible recovery. Preserve the original and verify exact final bytes and journal.
- **Environment or authority.** -
- **Historical baseline.** F · Outside historical checklist · priority - · release gate No.
- **Previous signed candidate `511c6b6d`.** Fully tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662) · APFS-ENOSPC.json (see private evidence archive)

### R02

**Recover work for config, initialization, workflow, build and Store** · **Partially tested** · Applicable.

- **Observed.** Exact-tree operation recovery tests preserved original effect and file boundaries during interruptions, including prior output and evidence retention. The exact packaged Core passed actual writer-death recovery for configuration, initialization, workflows, images and platform identity in owned local fixtures.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-WORKSPACE-TOOLS-REGRESSIONS.log (see private evidence archive) · EXACT-PACKAGED-CORE-DURABLE-RECOVERY.json (see private evidence archive)
- **Remaining.** Exercise approved installed config, initialization, workflow, build and Store Recover Work separately.
- **Environment or authority.** Hosted fixture; approved provider sandbox only for real Store recovery
- **Historical baseline.** P · Confirmed · priority Critical · release gate Yes for state integrity.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)

### R03

**Resolve stale task and duplicate or competing requests** · **Partially tested** · Applicable.

- **Observed.** Exact source fixtures verified stale input and competing requests preserve original task ownership and draft state.
- **Evidence class.** Exact-tree frontend regression only. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive)
- **Remaining.** Run signed desktop duplicate and competing cases under controlled original task ownership, including refused replay.
- **Environment or authority.** Hosted Apple Silicon and disposable copies
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for erroneous concurrent writes.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332533420, artifact 15339116296](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332533420/artifacts/15339116296) · GIT-RENAME-UNCONFIRMED-46332533420.png (see private evidence archive) · [Run 46333840305, artifact 15339223201](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46333840305/artifacts/15339223201)

### R04

**Network loss, expired access and recovery during actions** · **Partially tested** · Applicable.

- **Observed.** Exact-tree bounded transport and private-input tests passed including malformed, early failure and read-only transport handling using fixed test delegates.
- **Evidence class.** Exact-tree regression only. EXACT-TREE-TRANSPORT-PRIVATE-INPUTS.log (see private evidence archive)
- **Remaining.** Trigger native application connection loss or expiry for the actual sandbox, restore connectivity, and verify original operation reconciliation.
- **Environment or authority.** Hosted with disposable transport fixture; external test endpoint only when explicitly scoped
- **Historical baseline.** B · Confirmed · priority High · release gate Yes for repeating writes or unreliable required reads.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Actions run 46318196845](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46318196845) · EXACT-CORE-TRANSPORT-AND-PROVISION-REGRESSION.log (see private evidence archive) · EXACT-CORE-REMOTE-AND-ANDROID-REGRESSION.log (see private evidence archive)

### R05

**Display exact protected diagnostic details during fault** · **Partially tested** · Applicable.

- **Observed.** The exact signed renderer displayed native finality unknown and reason cancelled after Version Prepare, and retained the original Git cleanup-unknown diagnostic rather than reauthorizing the action.
- **Evidence class.** Exact installed-app subchecks. [Run 46406190119, artifact 15372881762](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406190119/artifacts/15372881762) · [Run 46409033297, artifact 15376120817](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409033297/artifacts/15376120817)
- **Remaining.** Exercise protected technical details for other original configuration and build fault cases.
- **Environment or authority.** Hosted signed app with fault and redaction fixtures
- **Historical baseline.** P · Confirmed · priority High · release gate Yes for secret disclosure.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662) · APFS-ENOSPC.json (see private evidence archive)

### R06

**WebView crash while a review modal is open** · **Partially tested** · Applicable.

- **Observed.** Exact source diagnostics tests verified isolated renderer failure storage, bounded public details and refused replay. The signed fixture preserved original unsubmitted review and exact project bytes when its proven WebContent process was terminated. Original workspace visibility did not recover. The alternate exact signed run deliberately terminated the original WebContent process with review pending, preserved exact project bytes, reopened after Force Quit, and proved stale Apply authority was gone.
- **Evidence class.** Exact installed-app failure and exact-tree regression. EXACT-TREE-FRONTEND-PINNED-PYTHON.log (see private evidence archive) · [Run 46412492198, artifact 15375399849](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15375399849) · [Run 46409326380, artifact 15376593129](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46409326380/artifacts/15376593129)
- **Remaining.** Verify in-process visibility recovery or normal quit after renderer loss. The force-restart safety path passed.
- **Environment or authority.** Hosted signed app, targeted disposable WebKit process fault
- **Historical baseline.** U · Confirmed · priority High · release gate Yes for replayable approvals.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46339324252, artifact 15341836500](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339324252/artifacts/15341836500) · [Run 46340681733, artifact 15341887974](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46340681733/artifacts/15341887974) · [Run 46341999449, artifact 15342806065](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341999449/artifacts/15342806065)

### R07

**Actual host low-storage and inaccessible account folder migration** · **Partially tested** · Applicable.

- **Observed.** Exact-tree transaction and owned image staging recovery regressions passed. The installed signed app accepted an explicit existing-image Apply on the bounded APFS volume. It reported not_started, clean, both native and core settled, and filesystem_error. All original project files remained intact. The accessibility observer stopped before the authorized retry; its original screenshot confirmed the settlement. The native retry after freeing space completed with byte-identical output, preserved the destination mode and original source, and retained the committed state through a normal quit and reopen. The final fixture detach check failed with the reopened app still using the project. An independent replay confirmed the same application failure heading and intact original files under pressure, and detached the fixture normally. Its visual assertion prevented the authorized retry in that session. The separate small version Save pressure case changed the approved version while its filler was unable to write more. That run retained 642 available blocks and did not establish a version-transaction storage error. The exact packaged Core passed both saved-version plan capacity errors and tested exact retry boundaries. Its disk failures came from the controlled Core fixture. The final exact installed replay passed the complete disk-pressure replacement subcase. It confirmed the original clean settlement, explicitly retried after freeing space, preserved file mode and source bytes, reopened and rechecked the durable output, then quit and detached the disposable volume normally.
- **Evidence class.** Exact installed signed app and exact source regression. EXACT-TREE-FOCUSED-REGRESSIONS.log (see private evidence archive) · CORE-EXISTING-IMAGE-APFS-PATCHED-3f24e626.json (see private evidence archive) · [Run 46404104656, artifact 15371898154](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46404104656/artifacts/15371898154) · SIGNED-APFS-SETTLEMENT-FIRST-ATTEMPT.json (see private evidence archive) · [Run 46405405551, artifact 15372786642](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46405405551/artifacts/15372786642) · [Run 46407667499, artifact 15374890146](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46407667499/artifacts/15374890146) · [Run 46406728972, artifact 15375025584](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375025584) · EXACT-PACKAGED-CORE-DURABLE-RECOVERY.json (see private evidence archive) · [Run 46412492198, artifact 15376641159](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46412492198/artifacts/15376641159)
- **Remaining.** The complete signed APFS image disk-full, retry, restart and normal cleanup path passed. Verify the separate inaccessible account folder migration.
- **Environment or authority.** Hosted disposable APFS quota/permissions; no owner disk use
- **Historical baseline.** U · Confirmed · priority High · release gate Yes for lost data or falsely committed state.
- **Previous signed candidate `511c6b6d`.** Partially tested. APFS-ENOSPC.json (see private evidence archive) · [Run 46305009515, artifact 15328746662](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46305009515/artifacts/15328746662) · [Run 46339833935, artifact 15342316803](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46339833935/artifacts/15342316803) · [Run 46341202952, artifact 15342383743](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46341202952/artifacts/15342383743) · [Run 46342490188, artifact 15342429938](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46342490188/artifacts/15342429938) · [Run 46343165804, artifact 15343735538](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343165804/artifacts/15343735538) · [Run 46343819004, artifact 15342893080](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46343819004/artifacts/15342893080) · [Run 46347558512, artifact 15345500553](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46347558512/artifacts/15345500553) · [Run 46348492732, artifact 15344838937](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46348492732/artifacts/15344838937) · CORE-IMAGE-APFS-FROZEN.json (see private evidence archive) · CORE-IMAGE-APFS-PATCHED.json (see private evidence archive) · AFTER-CANDIDATE-APFS-REGRESSION.log (see private evidence archive) · [Apdelrahman1911/mobile-release-kit/pull/110](https://github.com/Apdelrahman1911/mobile-release-kit/pull/110) · APFS-LOCAL-MEDIA-PREFLIGHT-3f24e626.log (see private evidence archive) · CORE-EXISTING-IMAGE-APFS-FROZEN.json (see private evidence archive) · CORE-EXISTING-IMAGE-APFS-PATCHED-3f24e626.json (see private evidence archive) · APFS-INTEGRATION-ANCESTRY-3f24e626.txt (see private evidence archive) · APFS-MEDIA-PRECHECK-TESTS-3f24e626.log (see private evidence archive) · [Actions run 46360021106, job 141690184383](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46360021106/job/141690184383) · [Actions run 46360021106, job 141705254098](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/46360021106/job/141705254098)

### R08

**Full keyboard and assistive-technology journey** · **Partially tested** · Applicable.

- **Observed.** The original signed version journey used keyboard shortcuts for field editing and returned an original Quit confirmation. Native content and navigation operated in the independent signed observer.
- **Evidence class.** Exact installed-app subchecks. [Run 46406728972, artifact 15375195575](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46406728972/artifacts/15375195575)
- **Remaining.** Complete keyboard-only movement through all ten destinations, focus return after dialogs and assistive technology sampling on the actual host.
- **Environment or authority.** Hosted GUI where supported or physical Mac with assistive tooling
- **Historical baseline.** U · Confirmed · priority Medium · release gate No unless a core path is inaccessible.
- **Previous signed candidate `511c6b6d`.** Partially tested. [Run 46332242868, artifact 15339630186](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339630186) · [Run 46332242868, artifact 15339262540](https://github.com/Apdelrahman1911/mobile-release-kit-sandbox-0213/actions/runs/46332242868/artifacts/15339262540)
