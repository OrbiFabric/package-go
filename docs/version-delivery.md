# Single-version delivery representation

Tracking: [package-go#30](https://github.com/OrbiFabric/package-go/issues/30), [package-go#32](https://github.com/OrbiFabric/package-go/issues/32) (unsigned attachment, receipt, reuse). Normative source: package-spec `b5345575d66b5eba116a8ef0733aab9b53d550c5`, [chapter 12](https://github.com/OrbiFabric/package-spec/blob/b5345575d66b5eba116a8ef0733aab9b53d550c5/specification/zh-CN/12-version-delivery.md) (`PKG-VDELIV-*`) and `PKG-CONTRACT-023`. APIs remain provisional.

A single-version representation delivers exactly one committed PackageVersion, with its original Package/Version identity, parent and ordinal, and without ancestors, objects, portable memory, history or evidence. It is a delivery copy, never a Package history, backup or Complete Package.

## Capability gate and compatibility

```go
const ProfileVersionDelivery, CapabilityVersionDelivery, VersionDeliveryNamespace,
      VersionDeliveryDomain, VersionDeliverySignatureDomain, VersionDeliveryAttachmentSchema,
      VersionDeliverySpecCommit
func VersionDeliverySupport() CapabilitySupport // CompleteSupport + capability + profile
```

The chapter applies only when `CapabilitySupport` names `CapabilityVersionDelivery`. `CompleteSupport()` is unchanged, so an existing reader still fails closed on a representation with `recognition=UNSUPPORTED`, `UNKNOWN_REQUIRED_CAPABILITY`, and reports every other input exactly as before; the new result fields stay `NOT_CHECKED`/`UNKNOWN`. `Complete`, `Verify` with complete support, `VersionSubject` and `VersionSignature` derivation are unchanged.

With the capability, recognition follows PKG-VDELIV-010..013 before the generic format checks:

- `complete.v1` and `version-delivery.v1` together, the profile without capability or declaration, the capability without the profile, the namespace bound to another capability, or the namespace directory left behind after its declarations were stripped: `structure=INVALID`, `INVALID_REPRESENTATION`, `representation=NOT_CHECKED`, `history_completeness=INVALID`.
- Everything stripped: the tree is a normal Package and is evaluated under the base rules (`representation=COMPLETE_PACKAGE`).
- A declared representation is never interpreted by file layout alone, and full-history operations (`ReadRoot`, `ReadHistory`, `Scan`, `Commit`, `PlanExport`/`PlanImport`, …) reject it with `ErrVersionDeliveryInput`.

One base-reader refinement comes from the same spec revision: a Root without `objects/` still fails with the base `INVALID_SCHEMA` error ("missing Core control directory") from every Root reader, including when other Root defects (bad HEAD, absent HEAD Version, bad `package.json`) are also present. Only when every other Root check passed does `Verify` additionally report the lineage reason it would otherwise hide (for example `MISSING_PARENT` in `vd-stripped-to-core-v3`, PKG-VDELIV-013). No dimension or reason of the base suite changes (`TestDeliveryCapableVerifierKeepsBaseResults`, `TestAbsentObjectStoreKeepsBaseReason`).

## Writing: plan, sign, codec

```go
func PlanVersionDelivery(ctx, source SnapshotSource, req VersionDeliveryRequest, l Limits, s CapabilitySupport) (VersionDeliveryPlan, error)
type VersionDeliveryRequest struct {
    VersionID         VersionID
    VersionSignatures []SignatureID                    // existing VersionSignatures to include
    Attachment        *VersionDeliveryAttachmentFacts // optional unsigned attachment.json
    Shared            bool                            // PKG-VDELIV-041: no recipient_label/purpose
    At                time.Time                       // created_at and UUIDv7 time
    Entropy           io.Reader                       // nil = crypto/rand
    ReservedIDs       []UUID
    HostCommitted     bool                            // witness, only when the observation has no HEAD
}
type VersionDeliveryAttachmentFacts struct {
    Title, Message, RecipientLabel, Purpose *string
    DeliveryID    *DeliveryID    // the Host delivery record of an offline delivery
    SenderProfile *SenderProfile // {ProfileID, Address (https), VersionName (1-64)}
}
func SignVersionDelivery(ctx, plan VersionDeliveryPlan, signer Signer, req SignVersionDeliveryRequest) (VersionDeliveryPlan, RepresentationSignature, error)
func (VersionDeliveryPlan) Descriptor() / RepresentationDigest() / Attachment() /
     RepresentationSignatures() / Entries() / Documents() / Source() SnapshotSource
```

`source` is a Host observation in Package layout. The target must be committed (PKG-VDELIV-001/080). When the observation carries `.packtell/HEAD` (for example a full Package Root), the planner reads the Root and every Version document, never another Version's objects, and refuses a Version that is not on the HEAD chain: a detached or interrupted-commit Version directory fails (`NON_LINEAR_HISTORY`/`MISSING_PARENT`), and a representation is rejected with `ErrVersionDeliveryInput`. A scoped observation without `HEAD` is accepted only with `HostCommitted`, the Host's witness from its own committed-Version record; a Host must never set it from a directory listing. Content is taken only from `.packtell/package.json`, `.packtell/versions/<id>/{version,manifest}.json`, the committed objects that manifest references and the selected `.packtell/verification/versions/<id>/<signature_id>.json` envelopes; `metadata/`, `history/` and `evidence/` are never opened. Every listed path is preflighted, so a scoped observation avoids failures caused by unrelated Working Tree paths. It checks the documents and their identities, derives the VersionSubject, rejects an `INVALID` sealed context (`INVALID_METADATA`), hashes every referenced object (`MISSING_OBJECT`, `OBJECT_HASH_MISMATCH`) and verifies every selected VersionSignature (`BAD_SIGNATURE`; unselected ones are not copied, none is fabricated). A Dirty Working Tree is irrelevant because only committed documents and objects are used.

The plan holds the exact tree of PKG-VDELIV-020: root payload equal to the manifest (including empty folders), `.packtell/{format.json, package.json, HEAD, versions/<id>/{version.json,manifest.json}}`, optional `verification/versions/<id>/*.json`, and `extensions/orbifabric.package.version-delivery/{representation.json, attachment.json?, signatures/}`. `package.json`, `version.json`, `manifest.json` and VersionSignatures keep their original bytes. `format.json` has `profiles=[version-delivery.v1]`, every capability required by the Version plus content-sha256, linear-history and the delivery capability, the Version's optional capabilities (plus version-signature when signatures are included) and the namespace declaration. A new UUIDv7 `representation_id` (and `attachment_id`) is allocated per plan. The descriptor has no `attachment_digest`: `attachment.json` is unsigned delivery material outside the representation digest and every signature (PKG-VDELIV-040/064); it is schema-checked when planned, and `sender_profile.address` must be an absolute `https` address without userinfo, query, fragment, whitespace or backslash (at most 2048 characters). With `Shared`, an attachment carrying `recipient_label` or `purpose` is rejected (`INVALID_SCHEMA`); recipients of a shared representation are told apart only by Host delivery records. Before returning, the plan's control tree and attachment are read back through the chapter 12 reader up to descriptor binding.

`SignVersionDelivery` signs `representation_digest` through the existing `Signer` port with the same selection pins as `CreateVersionSignature` (`local_device` offline key or `orbifabric_official` with environment/profile pins): the profile must match the selected type and key, the response is verified with strict Ed25519 before it is accepted, and any failure returns an error with no plan. There is no fallback to another signer and no dual signing. It returns a new plan; the input plan is unchanged. Signing input: `"orbifabric.package.version-delivery-signature.v1" + LF + J(envelope without signature)`.

`plan.Source()` streams the planned tree into the existing codecs: `PublishDirectory(ctx, plan.Source(), host, l, VersionDeliverySupport())` and `WriteZIP(...)`. Documents come from the plan; each payload stream opens the committed object and fails with `OBJECT_HASH_MISMATCH` unless bytes and size match. Both codecs validate the representation before writing and accept only an exact delivery without an invalid signature; `PublishDirectory` reads the sealed pending tree back through the same check before no-overwrite publication. For ZIP, the Host verifies the sealed artifact with `VerifyVersionDelivery(NewZIPSource(...))` before publishing it. The ZIP digest is never stored inside the representation; Host delivery records keep `representation_id`, `representation_digest`, the representation signature IDs and the final artifact digest (PKG-VDELIV-062).

### Rewriting only the attachment

```go
func RewriteVersionDeliveryAttachment(ctx, source SnapshotSource, req VersionDeliveryAttachmentRewrite, l Limits, s CapabilitySupport) (VersionDeliveryPlan, error)
type VersionDeliveryAttachmentRewrite struct {
    Attachment  *VersionDeliveryAttachmentFacts // nil removes attachment.json
    Shared      bool
    At          time.Time
    Entropy     io.Reader
    ReservedIDs []UUID
}
```

`source` is an existing representation (`NewZIPSource` over an artifact, a Directory or `plan.Source()`). It must be an exact delivery without an invalid VersionSignature or representation signature; an `INVALID` attachment in the source is simply replaced. Every other control document, the descriptor, every signature and the payload are reused byte for byte; no `Signer` is involved. Payload bytes are re-read from `source` at their payload paths and re-hashed on every write. Writing the plan with `VersionDeliverySupport()` gives a new artifact with the same `representation_id`, `representation_digest` and signatures and a new artifact digest (PKG-VDELIV-040, PKG-CODEC-003).

### One representation, many deliveries

The stable, signed object is the representation, not the ZIP. A Host plans and signs one representation and records each delivery (`delivery_id`, recipient, time, `representation_id`, `representation_digest`, signature IDs, artifact digest) in its own store. Verifying the same ZIP again gives the same result and `ArtifactDigestOf`; planning the same Version again allocates a new `representation_id` and therefore a new representation digest; writing the same plan with other ZIP options (method, level, display folder) keeps the representation digest and changes the artifact digest; an attachment rewrite keeps the representation and changes the artifact digest.

```go
func ArtifactDigestOf(ctx, r io.Reader, l Limits) (ContentID, int64, error)          // "sha256:" + hex of the raw bytes
func InspectVersionDeliveryZIP(ctx, a ArchiveSource, l Limits) (VersionDeliveryIdentity, error)
type VersionDeliveryIdentity struct {
    RepresentationID; RepresentationDigest; PackageID; VersionID
    VersionSignatureIDs, RepresentationSignatureIDs []SignatureID
    Descriptor VersionDeliveryDescriptor
}
```

`ArtifactDigestOf` streams the raw artifact bytes once (`RESOURCE_LIMIT` above `MaxTotalBytes`, cancellation honoured). `InspectVersionDeliveryZIP` reads the identity of a ZIP without comparing payload or verifying signatures: archive safety, recognition, the exact control tree, the descriptor binding and the representation signature file names. It is meant for routing and deduplication only; acceptance still needs `VerifyVersionDelivery`. A ZIP that is not a declared representation returns `ErrNotVersionDelivery`.

## Reading and verification

```go
func ReadVersionDelivery(ctx, source TreeReader, l Limits, s CapabilitySupport) (VersionDelivery, error)
func VerifyVersionDelivery(ctx, source SnapshotSource, l Limits, o VerificationOptions) (Verification, error)
func (Result) ExactDelivery() bool  // PKG-VDELIV-072 acceptance
func (Result) FormalDelivery() bool // plus representation_signature=VALID
func RepresentationDigest(ctx, d VersionDeliveryDescriptor, l Limits) (ContentID, error)
func RepresentationSigningInput(ctx, e RepresentationSignature, l Limits) ([]byte, error)
func ReadRepresentationSignature(ctx, r io.Reader, l Limits) (RepresentationSignature, error)
```

`Verify` recognizes a representation whenever its support names the capability; `VerifyVersionDelivery` is `Verify` with the capability added. Evaluation order (PKG-VDELIV-072): unsafe paths/archives; unsupported capabilities; declarations and HEAD (`INVALID_HEAD`; `unborn` is `INVALID_REPRESENTATION`); exact `.packtell/` tree (`INVALID_REPRESENTATION`, including `objects/` files, `metadata/`, `history/`, `evidence/`, other namespaces, other Versions); frozen capability coverage; namespace document schemas (`INVALID_SCHEMA` + `INVALID_REPRESENTATION`; an unknown `schema` value is never ignored; `attachment.json` is not one of them); sealed context (`INVALID_METADATA`); descriptor binding (`REPRESENTATION_BINDING_MISMATCH`: Package/Version IDs, recomputed subject/manifest/content-commitment digests, exact sorted `version_signature_ids`); attachment; payload; VersionSignatures; representation signatures.

New `Result` dimensions: `representation`, `version_payload`, `representation_signature`, `representation_identity`, `sealed_context`, `attachment`; `history_completeness=NOT_APPLICABLE`; reason codes `VERSION_PAYLOAD_MISMATCH`, `REPRESENTATION_BINDING_MISMATCH`, `INVALID_REPRESENTATION`, `INVALID_ATTACHMENT`.

`attachment` (`AttachmentState`) is `PRESENT_UNSIGNED` for a schema-valid `attachment.json`, `ABSENT` without one, `INVALID` for a malformed, oversized or schema-invalid one (adds `INVALID_ATTACHMENT` and changes no other dimension, reason or acceptance), and `NOT_CHECKED` when the structure is `INVALID` or the input is not a single-version representation. `ExactDelivery()`/`FormalDelivery()` ignore it. Adding, editing, removing or breaking `attachment.json` never changes the representation digest, a signature or another dimension (`TestUnsignedAttachmentNeverChangesOtherDimensions`). `VersionDelivery.AttachmentState` and `.Attachment` carry the read model; a Host shows it as unsigned and attributes nothing to a sender or delivery on the strength of `delivery_id`/`sender_profile` until they agree with its own records.

- Single version: `representation=SINGLE_VERSION`, `history_completeness=NOT_APPLICABLE` (never `FULL`), `working_state=NOT_CHECKED`, `evidence=ABSENT`. `committed_integrity` covers the target's manifest files at their payload paths only (`INVALID` wrong bytes, `UNAVAILABLE` missing); missing, altered or extra files/directories give `version_payload=MISMATCH`. `signature`/`identity` report included VersionSignatures only (trust purpose `orbifabric.package.version-signature.v2`); `representation_signature`/`representation_identity` report representation signers only (purpose `orbifabric.package.version-delivery-signature.v1`, `TRUSTED` only with no invalid representation signature). A VersionSignature trust rule, even for the same key, never makes the representation trusted. When structure is `INVALID`, payload/content/signature dimensions are `NOT_CHECKED`; on a binding mismatch `signature` is `ABSENT` without VersionSignature envelopes, otherwise `NOT_CHECKED`. `Verification.Delivery` keeps the read model, the item-by-item `PayloadComparison` and per-signature items; `Verification.Scope` is `VERSION_SCOPED{target}`.
- Any other recognized input: `representation=COMPLETE_PACKAGE`, the three representation dimensions `NOT_CHECKED`/`UNKNOWN`, all base dimensions unchanged, and `sealed_context` aggregated over every committed Version (`INVALID` > `NOT_CHECKED` > `VALID` > `ABSENT`; `NOT_CHECKED` when structure is `INVALID`), with per-Version states in `Verification.SealedContexts`. An `INVALID` sealed context adds `INVALID_METADATA` and changes no other dimension.

An exact delivery is accepted only when `ExactDelivery()`; a formal (signed) delivery additionally needs `FormalDelivery()`. An artifact with `representation_signature=ABSENT` is an unsigned copy.

### Trust purposes

The separation of `identity` and `representation_identity` holds only if the Host's `TrustPolicy` binds every rule to `TrustRequest.Purpose`: `orbifabric.package.version-signature.v2` for VersionSignatures and `orbifabric.package.version-delivery-signature.v1` (`VersionDeliverySignatureDomain`) for representation signatures. A policy keyed on the fingerprint alone would let a trusted VersionSignature key make a representation trusted, which PKG-VDELIV-061 forbids. `PinnedTrust(VersionSignatureTrustPin(fp), RepresentationTrustPin(fp2), …)` is a ready policy that matches purpose and fingerprint together and trusts nothing for any other purpose; Hosts with their own policy need a test equivalent to `vd-same-key-version-pinned` (`TestPinnedTrustIsPurposeBound`).

## Single-version delivery receipt (PKG-VDELIV-065/066)

```go
const VersionDeliveryReceiptKind = "version_delivery_receipt"
const VersionDeliveryReceiptSubjectSchema = "orbifabric.package.version-delivery-receipt-subject.v1"
const DeliveryReceiptPurpose = "orbifabric.package.delivery-receipt-subject.v1" // shared issuer trust purpose
func NewVersionDeliveryReceiptSubject(ctx, f VersionDeliveryReceiptFacts, l Limits) (EvidenceSubject, error)
func EvidenceSubjectCanonicalJSON(ctx, s EvidenceSubject, kind string, l Limits) ([]byte, error)
func SignVersionDeliveryReceipt(ctx, s EvidenceSubject, signer Signer, req SignVersionDeliveryReceiptRequest, l Limits) (EvidenceEnvelope, []byte, error)
func VerifyVersionDeliveryReceipt(ctx, envelope io.Reader, artifact *VersionDeliveryReceiptArtifact, l Limits, trust TrustPolicy) (VersionDeliveryReceiptVerification, error)
type VersionDeliveryReceiptArtifact struct { Archive ArchiveSource; Tree SnapshotSource; Digest *ContentID }
type VersionDeliveryReceiptResult struct { Receipt ReceiptState; ReceiptRepresentation, ReceiptArtifact ReceiptMatchState; ReasonCodes []ReasonCode }
```

A receipt is an `evidence-envelope.v1` of kind `version_delivery_receipt` whose subject binds `evidence_id`, `package_id`, `package_version_id`, `representation_id`, `representation_digest`, `artifact_digest`, `issuer`, Host-opaque `delivery_ref`/`recipient_ref` (`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`, never an e-mail or phone number), `created_at`, `observed_at` and `outcome`; it has no `version_subject_digest`. The issuer side builds and schema-checks the subject, signs `"orbifabric.package.evidence-envelope.v1" + LF + J(envelope without signature)` through the selected `Signer`, verifies the response with strict Ed25519 and returns canonical bytes; it reproduces `receipt_golden` byte for byte.

`VerifyVersionDeliveryReceipt` reports three results: `receipt` `VALID`/`INVALID` (schema, kind, subject or subject digest failure: `INVALID_EVIDENCE`; key, fingerprint or signature failure: `BAD_SIGNATURE`), and, only for a `VALID` receipt with an artifact, `receipt_representation` (descriptor `representation_id` and recomputed digest; an unreadable artifact or one without a schema-valid `representation.json` is `MISMATCH`, `RECEIPT_REPRESENTATION_MISMATCH`) and `receipt_artifact` (raw bytes against `artifact_digest`, `RECEIPT_ARTIFACT_MISMATCH`; `NOT_CHECKED` for a `Tree` without `Digest`). An `INVALID` receipt leaves both `NOT_CHECKED`; no artifact leaves both `NOT_CHECKED`. `MatchesArtifact()` is true only for VALID + MATCH + MATCH. Issuer trust is reported separately in `Identity` with purpose `DeliveryReceiptPurpose`; it is never part of the three results, and an `INVALID` receipt never consults trust. The raw-byte digest and the representation are read from one archive observation, which must stay stable until both are read. A held artifact refused by resource policy cannot be read safely: `MISMATCH` (both results when the raw bytes cannot be hashed) with the mismatch reasons plus `RESOURCE_LIMIT`, never `MATCH`. Argument errors, Host errors (archive open, read, instability), cancellation and an envelope over the JSON policy are returned as errors, not results. A receipt is a Host record: it is never embedded in a Package (`VerifyEvidence` reports an embedded one as `INVALID_EVIDENCE`), and `delivery.json` never references it.

## Save as my Package (single-version source)

`PlanMaterializeVersion` (and `MaterializeVersionPayload`) accept a single-version representation when the support names the capability. The representation must verify as an exact delivery with no invalid signature (`OBJECT_HASH_MISMATCH`, `MISSING_OBJECT`, `VERSION_PAYLOAD_MISMATCH`, `BAD_SIGNATURE`, `REPRESENTATION_BINDING_MISMATCH` otherwise), and the requested Version must be its target. No full history is required or claimed: `MaterializationPlan.Source` is `SINGLE_VERSION`, and every `MaterializationEntry.SourcePath` is the verified payload path (committed object paths for full-history sources, whose `Source` is `COMPLETE_PACKAGE`). The plan's `PackageID`/`VersionID` are the sender's; a Host saving the tree as its own Package allocates new identities and must not fabricate ancestors (PKG-VDELIV-002).

## Conformance

Both embedded snapshots are verbatim at `b5345575` (`conformance.SpecCommit` = `conformance.VersionDeliverySpecCommit`), SHA-256 pinned in their `checksums.json`; `scripts/check-foundation.py --spec-dir` proves that their union is exactly the 127 machine files of the upstream git tree (base 67 and Version Delivery 63 files; the manifest, `vocabularies/core.v2.json` and the receipt subject schema are in both, byte-identical). `conformance.Assets()` serves that whole tree (base with the Version Delivery snapshot overlaid), so every manifest row resolves; `conformance.VersionDeliveryAssets()` is the Version Delivery snapshot alone. `internal/specassets/vdelivery` holds the conformance manifest, the 54 `vd-*` fixtures, the five chapter 12 schemas, the profile, `vectors/version-delivery.v1.json` (TEST ONLY keys) and `vocabularies/core.v2.json`; the base snapshot holds every other file and also the manifest, `vocabularies/core.v2.json` and `version-delivery-receipt-subject.v1.schema.json` (an evidence subject schema the base evidence code validates). Base runners filter the manifest to the seven base levels and the 45 non-`vd-*` fixtures; the five `vd-*` fixtures also tagged `Complete Reader`/`Verifier` are checked against their base dimensions by `TestVersionDeliveryCapabilityFallback`.

- `TestVersionDeliveryVerifierConformance`: every fixture of the `Version Delivery Verifier` level with `VersionDeliverySupport()` and the case's trust pins; all expected dimensions must be equal (including `NOT_CHECKED` and `attachment`), reason codes exactly equal for single-version results and a superset otherwise (PKG-CONTRACT-021). A case with `runs=N` is verified N times from the same bytes with the same result and `ArtifactDigestOf` (`runs_policy`). Result: 44/44.
- `TestVersionDeliveryReceiptVerifierConformance`: every fixture of the `Version Delivery Receipt Verifier` level (raw envelope bytes, optional ZIP artifact); results and reason codes exactly equal (`receipt_policy`). Result: 10/10. `TestVersionDeliveryReceiptGoldenVector` reproduces `receipt_golden` (subject canonical bytes, subject digest, 1153-byte signing input and the fixture envelope) and `TestDeliveryDigestExcludesDisplayFields` the `delivery_digest` vector.
- `TestVersionDeliveryCapabilityFallback`: `CompleteSupport()` on the same fixtures. Every fixture whose `format.json` requires the capability matches the manifest's `capability_fallback` result exactly; legacy-level fixtures keep their base expectations. `vd-zip-duplicate` is rejected as `UNSAFE_ARCHIVE` (recognition `UNSUPPORTED`) because unsafe archives precede capability evaluation (PKG-CONTRACT-021/PKG-VDELIV-072).
- Writer tests reproduce `vd-single-version-v3` and `vd-single-version-v1` byte for byte except the newly allocated `representation_id` and representation signature, check the golden representation digest/signing input, round-trip Directory and ZIP output and reject tampered sources. `TestVersionDeliveryReuse` and `TestRewriteVersionDeliveryAttachment` cover the reuse model and attachment-only rewrites.

## API compatibility

New fields in `Result`, `Verification`, `MaterializationEntry` (`SourcePath`) and `MaterializationPlan` (`Source`), and the new `VersionDeliveryRequest.HostCommitted`, break unkeyed composite literals in downstream code; use keyed literals.

At `b5345575` (no compatibility layer): `VersionDeliveryDescriptor.AttachmentDigest` is removed and the representation digest no longer covers the attachment: a `representation.json` written by an earlier SDK (it always carries `attachment_digest`) now verifies as `structure=INVALID` with `INVALID_SCHEMA` + `INVALID_REPRESENTATION`, and such artifacts must be planned and signed again; `Result` has the new `attachment` field (JSON `"attachment"`, also `NOT_CHECKED` in `UncheckedResult`); `VersionDeliveryAttachment` and `VersionDeliveryAttachmentFacts` gain `DeliveryID`/`SenderProfile`; `VersionDeliveryRequest` gains `Shared`; `EvidenceSubject` gains `RepresentationID`, `RepresentationDigest`, `ArtifactDigest`, `DeliveryRef` and `RecipientRef`; `Delivery`/`DeliveryRequest` gain `Title`, `Message` and `SenderProfile`, which `DeliveryDigest` excludes; `conformance.SpecCommit` moves to `b5345575`.

## Not covered

Lineage of a scoped observation without HEAD (the Host's `HostCommitted` witness); privacy of attachment text and agreement of `delivery_id`/`sender_profile` with Host records (Host responsibility, PKG-VDELIV-040); storage, issuance policy and online lookup of receipts (Host records); ZIP artifact read-back before publication (Host step); importing a representation as a new Package beyond materialization planning; Linux-native Directory/ZIP Host runs and the seven-level Linux matrix for this module revision.
