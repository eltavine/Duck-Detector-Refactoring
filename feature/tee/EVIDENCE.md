# TEE evidence record

Status: reviewed

The TEE detector asks whether this device's hardware-backed keystore behaves like a genuine TEE or StrongBox KeyMint seen through an unmodified keystore2, and whether its attestation chain is consistent with that. It reports evidence; a clean result does not prove the TEE is genuine.

## Signals

### Attestation chain and RootOfTrust

- Observable signal: the attestation certificate chain of a freshly generated key and the fields of its attestation extension. The rows are Local chain, Main/StrongBox issuance authorization, Trust root, Chain layout, Certificate validity (when expired or not-yet-valid certificates are observed), Root fingerprint, RKP, RKP manufacturer, CRL, Tier, Challenge, Verified boot, Boot consistency, Versions (OS, vendor and boot patch levels), Device IDs, Key properties, User auth, Application and Module hash.
- Producing subsystem: KeyMint in the TEE or StrongBox, reached through keystore2, which also appends the RKP or factory certificates.
- Mechanism: the attestation extension carries a KeyDescription whose RootOfTrust holds deviceLocked, verifiedBootState and verifiedBootHash; the chain must verify up to a Google or known root and not appear in Google's revocation list. Per [Android Key Attestation — Expired factory keys](https://developer.android.com/privacy-and-security/security-key-attestation#expired_factory_keys) and Google's `android/keyattestation` verifier, expired non-leaf certificates in a signature-verified, non-RKP chain terminating at Google's legacy factory root (`SERIALNUMBER=f92009e853b6b045`) are surfaced as an informational `Certificate validity` note without raising a review verdict or tamper score, while RKP certificate expiration, leaf expiration and not-yet-valid certificates remain enforced certificate-validation failures.
- References: hardware/interfaces security/keymint/aidl KeyCreationResult.aidl (KeyDescription and RootOfTrust schema); [Android Key Attestation — Expired factory keys](https://developer.android.com/privacy-and-security/security-key-attestation#expired_factory_keys); Google `android/keyattestation` `KeyAttestationCertPathValidator.kt`.
- Applicability: KeyMint devices on Android 12 and later, and Keymaster 4 devices behind keystore2's compatibility layer; StrongBox only where advertised.
- Visibility limits: the chain is whatever keystore2 returns to this app, so a process that intercepts keystore2 can substitute it; revocation is checked online only with the user's consent and otherwise against the bundled list.
- Result states: consistent, suspicious, tampered, broken (no hardware-backed trust), inconclusive.
- Interpretation: chain and policy contradictions raise hard or soft policy indicators; a consistent chain is reported as aligned, never as proof that the TEE is genuine.

### Shared attestation issuance authorization

- Observable signal: signatures, issuer continuity, CA BasicConstraints, pathLenConstraint, optional keyCertSign usage, authenticated issuer SPKI roles, and root-nearest attestation (`1.3.6.1.4.1.11129.2.1.17`) and provisioning (`1.3.6.1.4.1.11129.2.1.30`) positions in each freshly requested system-signer chain.
- Producing subsystem: the attestation certificates returned by KeyMint through Android Keystore, including provisioned issuer certificates appended by keystore2.
- Mechanism: CertificateTrustAnalyzer owns signatures, issuer continuity and raw RFC 5280 CA-constraint diagnostics, including unavailable observations even when other constraints fail. SystemAttestationChainVerifier first authenticates the signatures and root/issuer SPKI profile, then applies the system-request issuance roles: factory issuer -> device AK -> target, or RKP intermediate -> provisioning server -> provisioned AK -> target. Extra CA certificates are rejected by these roles even when pathLenConstraint is unlimited or the extra certificate is self-issued. The root-side first .17 must certify the fresh target and its challenge. Provisioning .30 is optional; when present it must be directly above that target. It never selects or changes the authenticated issuer kind.
- Historical compatibility: Google's verifier deliberately accepts older Android chains that do not conform to generic PKIX constraints. The pinned official Sony factory fixture has an AK with cA=false and DigitalSignature rather than keyCertSign. An authenticated, otherwise valid four-certificate Factory path may therefore accept NOT_CA/CERT_SIGN_FORBIDDEN at its direct target-signing AK only. Raw diagnoses remain visible; the exception does not apply to upstream CAs, path length, added certificates, missing/unreadable constraints, signatures or challenges. The target and anchor remain excluded from intermediate path-length counting. These request-specific roles are never imposed on caller-selected ATTEST_KEY chains by the generic checker.
- References: [Android 16 CTS verifyCertificateChain](https://android.googlesource.com/platform/cts/+/d3cf8ecdfe20325e5d0815c9ef527b332b041d61/tests/tests/keystore/src/android/keystore/cts/KeyAttestationTest.java#2193) (intermediate StrongBox Subject consistency), [RFC 5280 section 4.2.1.3](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3) (KeyUsage), [section 4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9) (CA and path length), [section 6.1](https://www.rfc-editor.org/rfc/rfc5280#section-6.1) (trust anchor and path processing), [Android attestation verification](https://developer.android.com/privacy-and-security/security-key-attestation#retrieve-and-verify) (root-nearest trusted attestation extension and provisioning adjacency), and Android 16 [KeyCreationResult.aidl](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/keymint/aidl/android/hardware/security/keymint/KeyCreationResult.aidl) (certificate-chain order).
- Compatibility references: Google's [KeyAttestationCertPathValidator at 34652d3d](https://github.com/android/keyattestation/blob/34652d3df68b8d6887a6670b00eb0856090dae6d/src/main/kotlin/provider/KeyAttestationCertPathValidator.kt#L44) documents non-RFC legacy chains and validates issuance steps. Its [normal-chain tests](https://github.com/android/keyattestation/blob/d23d7f5/src/test/kotlin/VerifierTest.kt) include [sony-xperia10-iii/sdk33/TEE_EC.pem](https://github.com/android/keyattestation/blob/d23d7f5/testdata/sony-xperia10-iii/sdk33/TEE_EC.pem). These are public certificate fixtures, not private signing keys or device allowlists.
- Applicability: fresh default-system attestation requests in the main TEE path and advertised StrongBox path. Profile records describe issuance roles, not device identities or new trust anchors. Their evidence is pinned Google public fixtures and independently authenticated public issuer certificates; filenames and keybox DeviceID are not classification inputs. RKP profiles include both the 2026 EC root and the legacy RSA-root Droid CA2 prefix evidenced by `testdata/caiman/sdk36/TEE_EC_RKP.pem` at `d23d7f5`.
- Visibility limits: this local check cannot establish physical hardware identity or detect every misuse of an extracted AK private key. Unknown issuance prefixes and missing/unreadable constraints cannot be verified. Main and dedicated StrongBox chains share one consent-governed revocation snapshot per scan, with separate matches and deduplicated report evidence. Standard revocation rejects the affected path; local mass-abuse evidence remains WARN.
- Result states: verified only after all chain signatures, issuer continuity, supported issuance roles, target binding and applicable validity checks pass; otherwise invalid, including unavailable or unsupported checks.
- Interpretation: invalid chains enter the existing chain policy once, including failures of the dedicated StrongBox chain. Raw compatible historical AK diagnostics are accepted only by the authenticated direct-signing factory role. Every signature link is checked independently, and only established CAs consume path length. RKP metadata and an isolated boot-hash reference require a verified chain. Known revocations prevent a verified report, and the documented legacy-factory expiry exception remains unchanged. Invalid means local validation did not succeed; it does not alone prove compromise.
- Validation: `gradle --no-daemon :capability:attestation:data:unitTest :feature:tee:data:unitTest`. `CertificateAuthorizationTest` covers RFC constraints. `SystemAttestationChainVerifierTest` uses four official public chains and test-local EC-signed chains to cover normal factory/RKP issuance, illegal CA delegation, historical compatibility, extension/challenge binding and incomplete observations. RKP, report and boot-reference tests cover authentication gates and migrated callers. Historical public fixtures are evaluated at deterministic valid observation times; they do not claim present-day validity or non-revocation.

### StrongBox intermediate Subject consistency

- Observable signal: StrongBox text in an intermediate certificate X.500 Subject.
- Producing subsystem: the StrongBox attestation chain returned by Android Keystore and KeyMint.
- Mechanism: assessStrongBoxIntermediateSubject checks the whole intermediate Subject, ignoring case, independently of shared chain validation. Leaf and root markers do not count.
- References: [Android 16 CTS verifyCertificateChain](https://android.googlesource.com/platform/cts/+/d3cf8ecdfe20325e5d0815c9ef527b332b041d61/tests/tests/keystore/src/android/keystore/cts/KeyAttestationTest.java#2193).
- Applicability: the dedicated attestation request when StrongBox is advertised.
- Visibility limits: Subject text is a spoofable consistency signal, not cryptographic hardware identity. Unavailable Subject observations do not establish marker absence.
- Result states: marker found, marker absent, or Subject observation unavailable. Shared certificate validation still rejects an unavailable chain.
- Interpretation: only Subject and hardware-behavior findings remain in the StrongBox supplementary path. CA and issuance-role failures are owned by the shared chain policy.
- Validation: `StrongBoxCertificateChainTest` covers DER Subjects; shared-verifier tests separately cover public StrongBox certificate fixtures. StrongBoxCertificateChainRuntimeTest consumes the production collector, shared verifier and Subject assessment on the same two fresh snapshots, retaining tier/challenge/public-key/cleanup assertions. Its existing scopeLabel and expectedChainFailure arguments remain supported; failure combines Subject findings and an unverified chain. Build with `gradle --no-daemon :feature:tee:data:assembleDebugAndroidTest`. Compilation alone is not device validation.

### RKP manufacturer cross-check

- Observable signal: manufacturer key 3 in authenticated RKP ProvisioningInfo, `ATTESTATION_ID_MANUFACTURER` parsed from the leaf attestation extension, the attestation-side Build manufacturer selected by Android, and `ro.product.manufacturer`.
- Producing subsystem: the RKP server signs ProvisioningInfo into the certificate chain, KeyMint supplies the attestation ID, `Build.MANUFACTURER_FOR_ATTESTATION` supplies Android's preferred attestation-side value, and the system property service supplies the current product manufacturer.
- Mechanism: read the hidden `Build.MANUFACTURER_FOR_ATTESTATION` field through HiddenApiBypass. If it is unavailable, empty or `unknown`, use public `Build.MANUFACTURER`, matching Android's key generation fallback. Compare every available pair across the four values. Only use key 3 when the RKP analyzer has established a pinned Google root, verified shared CA/issuance authorization, adjacent extension placement and valid local certificate signatures. Normalize case and punctuation and allow containment for known naming differences such as `samsung` and `Samsung Electronics Co., Ltd.`. Missing values leave remaining pair checks active.
- References: [Android provisioning extension schema](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension_schema), [Android verification procedure](https://developer.android.com/privacy-and-security/security-key-attestation#retrieve-and-verify), and AOSP `AndroidKeyStoreKeyPairGeneratorSpi.java` lines 769–774, which prefers `Build.MANUFACTURER_FOR_ATTESTATION` and falls back to `Build.MANUFACTURER`. AOSP `Build.java` lines 118–130 defines `MANUFACTURER` from `ro.product.manufacturer` and declares the separate attestation field; issue 566467877 is a discovery reference for the key-3 observation.
- Applicability: compare all pairs among values available in this scan. Key 3 is used only from authenticated RKP chains; unavailable attestation ID, hidden Build field or system property does not suppress comparisons between the other values. If the preferred Build field is unavailable, the public Build field is used as a fallback.
- Visibility limits: local chain validation can be intercepted on a compromised OS. `MANUFACTURER_FOR_ATTESTATION` may intentionally differ from `ro.product.manufacturer`; Build's public manufacturer and `ro.product.manufacturer` are two access paths to the same property, not independent evidence. A mismatch does not by itself establish which source changed.
- Result states: all available values agree, at least one pair differs, partial comparison, no pair available.
- Interpretation: report which pair differs and the original values. A match is not proof that any source is genuine.

The hidden Build field reader is shared through the systemproperties capability. Build/libc/mapped property consistency is evaluated separately by [System Properties](../systemproperties/EVIDENCE.md#build-libc-and-mapped-property-consistency); this RKP check retains the four certificate-related sources above.

### RKP verified boot

- Observable signal: optional CBOR key 8 (`vb_state`) in the provisioning information extension of the RKP certificate.
- Producing subsystem: KeyMint reports Verified Boot state in the provisioning request. The RKP server signs the certificate and keystore2 returns the chain.
- Mechanism: read the extension nearest the root after the existing checks for the Google root, issuance roles, signatures, extension placement and known revocations. Compare the untagged text value with `green`.
- References: [Android provisioning extension schema](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension_schema), [Android verification procedure](https://developer.android.com/privacy-and-security/security-key-attestation#verifying), Android 16 [KeyMint color mapping](https://android.googlesource.com/platform/system/keymint/+/android-16.0.0_r1/ta/src/rkp.rs#98), [request field](https://android.googlesource.com/platform/system/keymint/+/android-16.0.0_r1/ta/src/rkp.rs#131) and [keystore2 chain handling](https://android.googlesource.com/platform/system/security/+/android-16.0.0_r1/keystore2/src/security_level.rs#637).
- Applicability: any authenticated RKP certificate with key 8, regardless of Android or RKP version.
- Visibility limits: a cached certificate can predate a change in boot state. Older certificates can omit the field.
- Result states: `green` passes. Other text raises one policy review warning. Missing or unauthenticated data adds no row. Tagged or non-text values produce a decoding note.
- Interpretation: the report and export show the state at provisioning. The current RootOfTrust check remains independent.

### RKP provisioning build metadata

- Observable signal: CBOR key 5 in the provisioning information extension, OID `1.3.6.1.4.1.11129.2.1.30`, displayed in the RKP build metadata row with its original nested keys and values.
- Producing subsystem: the remote provisioning server that issues the attestation signing certificate; this is certificate-time server metadata, not a fresh CTS execution on the device.
- Mechanism: require an authenticated RKP issuer profile and final issuance authorization, choose the provisioning extension nearest the root, require adjacency to the trusted attestation extension, a pinned Google root, valid local chain signatures and no known revocation matches on that chain, then decode the DER OCTET STRING and CBOR map. RKP identity survives absent .30 with metadata unavailable; a Factory certificate cannot acquire RKP identity by adding .30. The OCTET STRING wrapper must match its DER re-encoding; non-minimal BER lengths and constructed wrappers are rejected. The decoder accepts nested maps, booleans, byte strings and future fields without discarding known fields. Invalid known field types are reported separately; malformed DER/CBOR, duplicate keys and trailing data are unavailable. The decoding limit is 64 KiB; diagnostic text beyond 8192 characters is explicitly truncated, and metadata exceeding 32 collection nesting levels is explicitly unavailable for display.
- References: [Android verification procedure](https://developer.android.com/privacy-and-security/security-key-attestation#retrieve-and-verify), [provisioning extension schema](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension_schema), [X509Extension DER contract](https://developer.android.com/reference/java/security/cert/X509Extension#getExtensionValue(java.lang.String)), and [Android 16 RKP interface versioning](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/rkp/aidl/android/hardware/security/keymint/IRemotelyProvisionedComponent.aidl). Discovery only: [issue 566467877](https://issuetracker.google.com/issues/566467877) reports key 5 and APPROVED / NOT_APPROVED values; as checked on 2026-10-22, the issue is assigned and contains no authoritative definition of their nested schema or approval semantics.
- Applicability: any collected chain carrying this extension. Its map is unversioned and key 5 is optional and undocumented. RKP V3 is a provisioning protocol generation (introduced with Android 14), distinct from the attestation extension version and KeyMint version; neither Android release nor attestation version identifies the protocol used to issue a particular certificate. No V1/V3 approval rule is inferred.
- Visibility limits: non-RKP/factory certificates and certificates without key 5 cannot provide these observations. Local validation can be intercepted on a compromised system. Metadata reflects the certificate's issuance context and does not establish the current build's CTS or Play Integrity state. No additional service access, network request or keystore operation is made.
- Result states: informational metadata present, key 5 absent, partial decoding (including missing required keys 1 or 4), unavailable decoding, unauthenticated chain. The last four do not mean CTS failure or absence of tampering.
- Interpretation: show diagnostic CBOR text only. APPROVED, NOT_APPROVED and future values never affect the verdict, tamper score or indicator counts. CTS status remains undetermined on all generations, including V3, until the server-side contract is documented and independently validated. When key 5 is displayed, the report and text export explicitly state that Fingerprint/VBMeta comparisons were not performed and that provisioning metadata may predate a system update.
- Validation: `./gradlew :feature:tee:data:unitTest :feature:tee:presentation:unitTest`. Parser fixtures cover nested/future fields, malformed and non-DER encodings, deeply constructed ASN.1, counts outside the model's range and decoding limits; analyzer tests cover trust, extension placement and root-nearest selection with leaf-added extensions; reducer tests verify informational severity, export and unchanged verdict/score.

The feature uses `com.upokecenter:cbor:4.5.6`, the latest stable Maven Central release inspected, through a feature-local parser. The [Java library](https://github.com/peteroupc/CBOR-Java) supports RFC 8949, Java 8 and the project's API 29 minimum; it is Unlicense/CC0 and brings `numbers:1.8.2` and `datautilities:1.1.0`. Its [map-decoding denial of service advisory](https://github.com/peteroupc/CBOR-Java/security/advisories/GHSA-fj2w-wfgv-mwq6) was fixed in 4.5.1; shared reference resolution remains disabled. The library bounds decoding nesting at 500. Library objects do not cross the parser boundary. Bouncy Castle already used by attestation handles ASN.1 wrapping. No latency or memory improvement is claimed.

#### Fingerprint and historical VBMeta comparison constraints

The following contracts describe different evidence sources; their field names and guarantees are not interchangeable. References use `android-16.0.0_r1` unless stated otherwise.

- [RemoteKeyProvisioning CborUtils.java](https://android.googlesource.com/platform/packages/modules/RemoteKeyProvisioning/+/android-16.0.0_r1/app/src/com/android/rkpdapp/utils/CborUtils.java), `buildUnverifiedDeviceInfo()`, places `Build.FINGERPRINT` in the CSR's unverified `fingerprint` entry. Server signing does not establish that this Android-side input was independently verified.
- The RKP HAL's [DeviceInfoV1](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/rkp/aidl/android/hardware/security/keymint/DeviceInfoV1.cddl), [DeviceInfoV2](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/rkp/aidl/android/hardware/security/keymint/DeviceInfoV2.cddl) and [DeviceInfoV3](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/rkp/aidl/android/hardware/security/keymint/DeviceInfoV3.cddl) define `vbmeta_digest` as an AVB-derived byte string, optional in V1 and required in V2/V3. These are request schemas, not X.509 provisioning-extension schemas.
- [VtsRemotelyProvisionedComponentTests.cpp](https://android.googlesource.com/platform/hardware/interfaces/+/android-16.0.0_r1/security/rkp/aidl/vts/functional/VtsRemotelyProvisionedComponentTests.cpp) generates a KeyMint attestation and a fresh `generateCertificateRequestV2` CSR in the same test and compares their AVB values, including `vbmeta_digest`. It does not compare an older server-issued certificate to the current boot or establish an invariant across OTA updates.
- The [public provisioning extension schema](https://source.android.com/docs/security/features/keystore/attestation#provisioninginfo_extension_schema) defines keys 1, 4 and optional 6, 7 and 8. It gives no key 5 field mapping, fingerprint or VBMeta guarantee. Authenticating an extension establishes the provenance of its bytes, not the semantics of undocumented nested keys. CSR-style names found inside key 5 also remain opaque diagnostic data.

Consequently no Fingerprint or historical VBMeta comparison is currently performed. The existing collector obtains certificates rather than the original authenticated CSR. A supported comparison needs an authoritative certificate field contract covering location, type, encoding, provenance and measurement context, plus representative authenticated certificate fixtures. A certificate validity date alone does not establish that provisioning and current attestation observed the same boot.

For a future implementation, absent fields, malformed encodings, unknown schemas, unauthenticated chains and unavailable current values must remain distinct from a completed comparison. Build updates and pre/post-OTA certificates require explicit historical-change handling. Even a confirmed historical difference must not alone raise FAIL, a tampering verdict or a CTS conclusion. Parser/analyzer tests already cover missing and malformed fields and trust gates; reducer regressions ensure apparent Fingerprint/VBMeta values remain INFO with unchanged verdict, score and indicator counts.

### Isolated VBMeta property view

- Observable signal: the runtime `ro.boot.vbmeta.digest` read in the ordinary app and the existing isolated helper.
- Producing subsystem: init boot properties, Bionic property areas, SELinux bootloader_prop and ActivityManager isolated services.
- Mechanism: a fixed read-only helper transaction returns the digest and the isolated UID after verifying Process.isIsolated(); compare valid SHA-256/SHA-512 hexadecimal strings case-insensitively. No arbitrary property access is exposed.
- References: system/sepolicy `2d47275cd`, public/isolated_app.te (domain), private/property_contexts (ro.boot. prefix), private/domain.te (get_prop(domain, bootloader_prop)), public/te_macros; frameworks/base `5dc587ee35be`, core/jni/android_os_SystemProperties.cpp; bionic `aa576c5c9`, libc/system_properties/system_properties.cpp.
- Applicability: Android versions with a readable VBMeta digest and the existing isolated helper binding.
- Visibility limits: missing/empty properties (including legacy devices), hidden API failures, malformed digests, binding failure or timeout; a matching pair is not hardware attestation.
- Result states: match, mismatch, unavailable, not run.
- Interpretation: different valid values independently warrant supplementary WARN, including one all-zero digest differing from the other nonzero digest. A previously confirmed Boot consistency hard anomaly takes precedence without adding a duplicate score. Missing reads are INFO, not evidence of tampering.

### Keystore behaviour probes

- Observable signal: the rows Key pair, AES-GCM, Lifecycle, KeyMint crypto, Timing, Oversized challenge, Keybox, ImportKey narrative, Pure cert, Pure cert level, Pure cert metadata, Update path, Update persistence, Pruning, Dual algorithm, Biometric TEE, StrongBox and ID attestation.
- Producing subsystem: the AndroidKeyStore provider in this process, keystore2, and the vendor KeyMint.
- Mechanism: each probe performs a keystore operation whose result a genuine stack fixes, for example a fresh signature that verifies against the leaf certificate.
- References: system/security keystore2/src/operation.rs (operation pruning, BACKEND_BUSY, MAX_RECEIVE_DATA, check_active); hardware/interfaces security/keymint IKeyMintOperation.aidl and KeyCreationResult.aidl (attestation IDs and patch level tags); frameworks/base core/java/android/content/pm/PackageManager.java (FEATURE_STRONGBOX_KEYSTORE).
- Applicability: deep checks run only when attestation reports a TEE or StrongBox tier.
- Visibility limits: the probes can compete with other operations; the bounded operation-slot observation runs after the other deep probes. A probe that throws did not complete rather than establishing a violation.
- Result states: passed, failed, did not complete, skipped.
- Interpretation: only an observed contradiction is a failure; exceptions and skipped probes read "Did not complete" or "Skipped" at INFO.

### Legacy certificate path and Binder comparison coverage

- Observable signal: certificate DER differences across Java KeyStore, generateKey and getKeyEntry (or Keystore1 get), leaf/issuer public-key equality, and the result of a fresh signing operation.
- Producing subsystem: AndroidKeyStore, Keystore1/Keystore2 Binder APIs and KeyMint.
- Mechanism: compare independently obtained, parseable certificate materials; reset captures per cycle and retain an observed difference even when a later cycle fails. Remove the probe alias and restore the local capture hook on every normal or exceptional return.
- References: NativeTest-publish KeyAttestation.java and KeyDetector BinderConsistencyChecker; frameworks/base keystore/java/android/security/keystore2; system/hardware/interfaces/keystore2/aidl/android/system/keystore2.
- Applicability: legacy get path on API 23–30, Keystore2 path on API 31+, when the deep scan is applicable.
- Visibility limits: missing captures, denied hidden APIs, inaccessible services, failed DER parsing and failed signing are incomplete observations. A missing certificate is not proof of equality or tampering.
- Result states: match, mismatch, unavailable, coverage limited, observed signing failure. Independent verified contradictions are not suppressed by missing coverage.
- Interpretation: comparable divergent DER is FAIL; identical leaf/issuer SPKI is a legacy WARNING (the same key is not universally forbidden by X.509). A failed Keystore2 capture-hook installation retains the established supplementary FAIL, independently of certificate comparisons, with each established independent check retaining its score contribution. Legacy-only hook failure remains WARN. Failure of the original active key generation, signing, Java chain or direct entry read and material collection requirements remains FAIL; missing additional independent capture material alone reduces coverage. Repeated generateKey/getKeyEntry divergence contributes one supplementary finding.

### Operation resource observations and challenge length

- Observable signal: operation creation and completion indices, and accepted or rejected oversized attestation challenges.
- Producing subsystem: Keystore2 operation database and KeyMint.
- Mechanism: observe the existing bounded 18-operation workload after other deep probes; do not infer a fixed hardware capacity or FIFO eviction guarantee. Always attempt challenge requests of 256, 512 and 4096 bytes; a 32-byte control qualifies negative evidence only.
- References: system/security keystore2/src/operation.rs (pruning malus, operation age, running siblings); hardware/interfaces/security/keymint/aidl/android/hardware/security/keymint/Tag.aidl (ATTESTATION_CHALLENGE maximum 128 bytes) and ErrorCode.aidl (INVALID_INPUT_LENGTH = -21); frameworks/base keystore/java/android/security/KeyStoreException.java (internal vs public error codes).
- Applicability: the selected hardware security level; hidden internal errors may be unavailable.
- Visibility limits: hardware operation limits, competing clients, and general signing failures are vendor dependent. A rejected challenge with an unknown error does not establish length enforcement.
- Result states: completion/failure indices, creation failure; accepted challenge, confirmed length rejection, inconclusive, control failure.
- Interpretation: operation order/capacity remain INFO; preserve the original 18-operation no-invalidation predicate. A successful oversized attestation is WARNING; confirmed length rejections can pass; inconclusive rejection or failed control reduces coverage. KeyDetector's unreachable 32-operation branch and fixed 15-operation assumption are not imported.

### Operation error path

- Observable signal: the answers to updateAad on a signing operation, update with 0x8001 bytes, and update after abort, through keystore2's private binder.
- Producing subsystem: keystore2 for input length and finalized operations; the vendor KeyMint for updateAad.
- Mechanism: keystore2 rejects more than 0x8000 bytes and answers calls on finalized operations with INVALID_OPERATION_HANDLE itself; updateAad is forwarded to the vendor unchecked.
- References: system/security keystore2/src/operation.rs; hardware/interfaces IKeyMintOperation.aidl ("only applies to AEAD modes", no mandated error); system/keymint ta/src/operation.rs (the reference TA rejects it).
- Applicability: Android 12 and later; the known updateAad vendors are Samsung and Xiaomi on MediaTek.
- Visibility limits: the private binder path needs hidden API access; setup failures leave the probe incomplete.
- Result states: native-style errors, keystore2-enforced divergence, updateAad accepted, partially evaluated, did not complete.
- Interpretation: a keystore2-enforced divergence is a FAIL; updateAad acceptance outside the known vendors is a WARN, because the HAL permits it.

### Native process-side probes

- Observable signal: the binder ioctl in this process (GOT entry, prologue, honeypot timing), a TrickyStore-named mapping, leaf certificate DER fingerprints, tracing and syscall parity.
- Producing subsystem: this app process's libbinder and memory map.
- Mechanism: an interception module that hooks the binder ioctl in the app changes its GOT entry or prologue, or slows keystore-shaped transactions; its library appears in /proc/self/maps.
- References: Discovery only: the GOT, prologue, honeypot and DER signatures follow observed TrickyStore behaviour; TrickyStore's source was not reviewed here. The maps check reads /proc/self/maps as documented in kernel/common Documentation/filesystems/proc.rst.
- Applicability: all ABIs for the maps and DER checks; the prologue decoding is ABI specific.
- Visibility limits: a module that only runs inside keystore2 leaves this process untouched; if libduckdetector does not load, none of these probes run.
- Result states: detected, not detected, native probes did not run.
- Interpretation: the three ioctl observations are one finding and the maps hit another; when the native probes did not run, a consistent verdict reports SUPPORT instead of all-clear.

### Timing side channel and skip signatures

- Observable signal: getKeyEntry timing for attested and non-attested keys through keystore2's private binder, and the exception stacks captured when that measurement cannot start (the Timing side-channel row; TEE Simulator's legacy-database stack also marks the TEE Simulator generate-mode fingerprint row).
- Producing subsystem: keystore2 and any process intercepting its binder calls.
- Mechanism: an interception module that post-processes attested keys adds latency, and some modules answer with characteristic error codes and stacks.
- References: frameworks/base core/java/android/content/pm/PackageManager.java (FEATURE_KEYSTORE_APP_ATTEST_KEY). Discovery only: the TrickyStore and TEE Simulator stack signatures come from collected samples.
- Applicability: needs PURPOSE_ATTEST_KEY; devices that do not advertise app attestation keys are expected to refuse it.
- Visibility limits: timing varies with CPU frequency and load; the proxy numbering in the stack needles depends on this app's own proxy creation.
- Result states: measured, suspicious, skipped with a matched signature, skipped.
- Interpretation: the specific signatures are FAIL worded as matching a known keystore-interception module; the generic binder exception fallback applies only where app attestation keys are advertised.

### generateKey reply structure

- Observable signal: the reply keystore2 sends for this app's own generateKey call, read as a stable AIDL parcel (the TEE Simulator generate-mode fingerprint row).
- Producing subsystem: keystore2, which adds its own USER_ID to the KeyMint characteristics, the KeyMint behind it, and any process intercepting its binder calls.
- Mechanism: keystore2's store_new_key appends a SOFTWARE-level USER_ID after the KeyMint characteristics of every key it stores, so a reply without it as the last authorization was not assembled by keystore2; every AOSP KeyMint path returns CREATION_DATETIME at the KEYSTORE level.
- References: system/security keystore2/src/security_level.rs (store_new_key) and keystore2/src/km_compat/km_compat.cpp; system/keymint common/src/tag/info.rs and system/keymaster ng/AndroidKeyMintDevice.cpp (CREATION_DATETIME at KEYSTORE); hardware/interfaces security/keymint/aidl Tag.aidl (CREATION_DATETIME only has to be software-enforced); frameworks/native libs/binder/rust/src/parcel.rs (non-null markers and self-counting size headers).
- Applicability: keystore2, so Android 12 and later.
- Visibility limits: an interceptor that simulates KeyMint beneath keystore2 leaves keystore2's own reply intact, so these checks see only what the simulated KeyMint returns; the TEE Simulator samples come from earlier releases.
- Result states: matched, review, clean, unavailable.
- Interpretation: a reply keystore2 could not have assembled is FAIL; a CREATION_DATETIME outside KEYSTORE, which the KeyMint spec permits, is WARN.

### Keystore2 binder, grant and metadata probes

- Observable signal: the rows Grant isolated-domain, Grant caller binding, Grant access vector, Grant self-domain, Keystore2, Legacy keystore, Metadata key, Metadata shape, Binder hook, Patch mode, Binder chain and Cert post-processing.
- Producing subsystem: keystore2's IKeystoreService and IKeystoreSecurityLevel binder interfaces, and any process that intercepts them in this app or in keystore2.
- Mechanism: keystore2 fixes how grants bind to a grantee, which metadata getKeyEntry returns, and which binder objects answer; an interception layer that rebuilds these answers diverges from them.
- References: system/security keystore2/src/operation.rs for the operation semantics these probes share. The grant, metadata and binder expectations follow keystore2's AIDL as the probes implement it, and keystore2's grant and service code was not reviewed in this pass.
- Applicability: Android 12 and later with keystore2; grant probes need the isolated grantee service.
- Visibility limits: hidden API access and the isolated service must be available, or the probes report unavailable.
- Result states: consistent, diverged, crashed, unavailable, skipped.
- Interpretation: divergence is a supplementary FAIL or WARN by row; the dashboard picks the most specific grant finding.

### SOTER environment

- Observable signal: whether Tencent's SOTER service is reachable and can prepare keys and sessions, and whether its package is visible.
- Producing subsystem: the vendor SOTER Treble service and PackageManager.
- Mechanism: a likely SOTER device with a Simplified Chinese locale, no visible service package and no biometrics is an unusual environment.
- References: Discovery only: the SOTER behaviour follows Tencent's client library; package visibility follows frameworks/base PackageManager.java and the TEE module's own queries declaration.
- Applicability: devices in SoterSupportCatalog.
- Visibility limits: the query is declared in this module's manifest; BiometricManager needs USE_BIOMETRIC from the host.
- Result states: available, damaged, abnormal environment, skipped.
- Interpretation: WARN or FAIL as a supplementary indicator, never a policy verdict.

### SOTER reply integrity

- Observable signal: the ASK and AuthKey blobs the SOTER service exports to this app (their public key, signature, cpu_id and uid), and whether init reports the stock vendor.soter service as stopped while SOTER answers (the Soter and Soter reply integrity rows).
- Producing subsystem: Tencent's SOTER service, which forwards ISoterService calls to the vendor SOTER HAL and its TA, and any module that answers in their place.
- Mechanism: a TA exports a length-prefixed JSON followed by an RSA-PSS signature, and the JSON carries the TA's cpu_id, an anti-replay counter and the uid the caller passed; the probe sets SoterCoreTreble.uid, which defaults to 0, to this app's uid. OhMyKeymint's D-Soter mode answers inside the SOTER service process with D-Soter's fixed placeholder key, a 256-byte all-zero signature, cpu_id 0000000000000000, counter 0 and uid 0; its relay mode returns blobs made by the relay's own device, whose cpu_id and uid 0 ASK key were sampled; its software TA takes the HAL's service name after stopping vendor.soter. D-Soter's exact zero signature and zero cpu_id are reported as D-Soter markers, and the same all-zero values in other lengths separately; the signature is checked even when the JSON cannot be read. The cpu_id, uid and counter rules apply only to a blob that carries all three.
- References: system/sepolicy private/property_contexts and private/domain.te (init.svc.vendor.* is vendor_default_prop, which appdomain can read only where compatible properties are not enforced). Tencent soter 2.0.7 soter-core SoterCoreTreble, SoterCoreBase and SoterPubKeyModel, and its server-sample RSAUtil and example AuthKey. OhMyKeymint pif-spoof/src/soter/wire.rs, soter-ta/src/remote.rs, soter-ta/src/state.rs and template/soterta.sh.
- Applicability: devices whose SOTER service answers the probe; the vendor.soter check only where init.svc.vendor.soter is readable and the stock HAL runs under that service name.
- Visibility limits: only what the SOTER service returns is visible, so a module that signs with real keys and a plausible cpu_id, as OhMyKeymint's local software TA does, leaves no blob marker; the relay checks know only the relay OhMyKeymint fills in by default, and its uid 0 ASK key appears only when uid 0 is queried, while this probe queries its own uid; where compatible properties are enforced the vendor.soter state reads empty and that check stays silent.
- Result states: no marker, placeholder key, D-Soter zero signature, zero signature of another length, D-Soter zero cpu_id, zero cpu_id of another length, known relay cpu_id, known relay key, uid mismatch, cpu_id mismatch, non-positive counter, stock HAL stopped.
- Interpretation: the placeholder key and an all-zero signature of any length, which no RSA signing operation produces, are a supplementary FAIL; the other markers are a supplementary WARN; none of them changes the attestation verdict. No specification fixes a TA's first counter value, so a non-positive counter is a heuristic that has been checked against Tencent's sample and OhMyKeymint's TA but not against every vendor TA.

## Known gaps

- Oversized challenge rejection is confirmed only with the internal KeyMint INVALID_INPUT_LENGTH (-21) code after a successful normal-length control. Where the code is inaccessible or other errors occur, the result is inconclusive; the public numeric error category alone does not identify this error.
- The update subcomponent probe classifies `setKeyEntry` failures on Android 13+ (API 33+) via `android.security.KeyStoreException.getNumericErrorCode()` (`ERROR_KEY_DOES_NOT_EXIST`); pre-API 33 or untyped failures report the probe as not completed instead of matching message text.
- TeeCardModelMapper chooses the dashboard's top finding by matching report text; see docs/architecture/follow-ups.md.

### Isolated boot hash and SOTER safety follow-up

- AOSP CTS KeyAttestationTest.checkRootOfTrust checks verifiedBootHash against the runtime digest for products launched on API 34+ (ro.product.first_api_level), with a 32-byte hash. The supplementary trusted reference uses that known launch range, matching hardware attestation/keymaster levels, locked Verified boot, matched challenge, Google anchor, valid chain signatures, verified shared CA/issuance authorization, no issuer or enforced validity issues, and no known revocations. An unavailable launch property does not establish applicability. Older or unknown launch versions retain process-to-process comparison; the existing BootConsistencyProbe policy is unchanged. CRL absence is not proof of non-revocation.
- An isolated mismatch warrants WARN unless an existing Boot consistency hard anomaly already accounts for it. Dual-zero without a qualifying reference, or missing material without a demonstrable contradiction, is unavailable rather than match.
- Tencent SOTER 2.0.7 (26880b0), SoterCoreTreble.hasAppGlobalSecureKey catches RemoteException and returns false, and removeAppGlobalSecureKey calls removeAllAuthKey(uid). The adapter reads the actual service reply for ASK/AuthKey existence. Only the standalone Duck main process with an exclusive application UID may provision an explicitly absent ASK, after a second absence check, with no routine UID-wide deletion. After a readable ASK and failed AuthKey generation, the second attempt may reset the ASK once using removeAllAuthKey only in the standalone exclusive UID, after rechecking existence. A successful reset permits one new provisioning attempt; prior ASK evidence is retained. SDK hosts cannot reset ASK. This creates a persistent own-UID ASK for subsequent scans; other SDK hosts cannot provision it. There is no atomic vendor create-if-absent contract, so an unsuccessful/unknown creation is not retried in the same scan. AuthKey cleanup uses only the attempted unique alias with autoDeleteAsk=false. Cleanup coverage is independent of functional damage and reply anomalies.
- Binder chain collection preserves each cycle's confirmed lifecycle contradiction, compares Java certificates with both captured and direct replies independently, and treats reflection failure separately from a successfully read null CA field. Valid leaf comparisons survive malformed CA chains. Deletion is checked only for a generation that actually completed; the next failed generation may already have deleted the previous alias as part of its setup.
- Unavailable isolated VBMeta and SOTER cleanup can limit dashboard coverage. Once the SOTER service is reachable, failed key preparation or signing remains a functional FAIL even when coverage is incomplete; independent reply anomalies remain visible.
