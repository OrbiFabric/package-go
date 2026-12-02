# Single-version delivery representation

Tracking: [package-go#30](https://github.com/OrbiFabric/package-go/issues/30). Normative source: package-spec `d6210ea230a629d550eab3ab741593c5645463b8`, [chapter 12](https://github.com/OrbiFabric/package-spec/blob/d6210ea230a629d550eab3ab741593c5645463b8/specification/zh-CN/12-version-delivery.md) (`PKG-VDELIV-*`) and `PKG-CONTRACT-023`. APIs remain provisional.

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
    Attachment        *VersionDeliveryAttachmentFacts // optional attachment.json
    At                time.Time                       // created_at and UUIDv7 time
    Entropy           io.Reader                       // nil = crypto/rand
    ReservedIDs       []UUID
    HostCommitted     bool                            // witness, only when the observation has no HEAD
}
func SignVersionDelivery(ctx, plan VersionDeliveryPlan, signer Signer, req SignVersionDeliveryRequest) (VersionDeliveryPlan, RepresentationSignature, error)
func (VersionDeliveryPlan) Descriptor() / RepresentationDigest() / Attachment() /
     RepresentationSignatures() / Entries() / Documents() / Source() SnapshotSource
```

`source` is a Host observation in Package layout. The target must be committed (PKG-VDELIV-001/080). When the observation carries `.packtell/HEAD` (for example a full Package Root), the planner reads the Root and every Version document, never another Version's objects, and refuses a Version that is not on the HEAD chain: a detached or interrupted-commit Version directory fails (`NON_LINEAR_HISTORY`/`MISSING_PARENT`), and a representation is rejected with `ErrVersionDeliveryInput`. A scoped observation without `HEAD` is accepted only with `HostCommitted`, the Host's witness from its own committed-Version record; a Host must never set it from a directory listing. Content is taken only from `.packtell/package.json`, `.packtell/versions/<id>/{version,manifest}.json`, the committed objects that manifest references and the selected `.packtell/verification/versions/<id>/<signature_id>.json` envelopes; `metadata/`, `history/` and `evidence/` are never opened. Every listed path is preflighted, so a scoped observation avoids failures caused by unrelated Working Tree paths. It checks the documents and their identities, derives the VersionSubject, rejects an `INVALID` sealed context (`INVALID_METADATA`), hashes every referenced object (`MISSING_OBJECT`, `OBJECT_HASH_MISMATCH`) and verifies every selected VersionSignature (`BAD_SIGNATURE`; unselected ones are not copied, none is fabricated). A Dirty Working Tree is irrelevant because only committed documents and objects are used.

The plan holds the exact tree of PKG-VDELIV-020: root payload equal to the manifest (including empty folders), `.packtell/{format.json, package.json, HEAD, versions/<id>/{version.json,manifest.json}}`, optional `verification/versions/<id>/*.json`, and `extensions/orbifabric.package.version-delivery/{representation.json, attachment.json?, signatures/}`. `package.json`, `version.json`, `manifest.json` and VersionSignatures keep their original bytes. `format.json` has `profiles=[version-delivery.v1]`, every capability required by the Version plus content-sha256, linear-history and the delivery capability, the Version's optional capabilities (plus version-signature when signatures are included) and the namespace declaration. A new UUIDv7 `representation_id` (and `attachment_id`) is allocated per plan. Before returning, the plan's control tree is read back through the chapter 12 reader up to descriptor binding.

`SignVersionDelivery` signs `representation_digest` through the existing `Signer` port with the same selection pins as `CreateVersionSignature` (`local_device` offline key or `orbifabric_official` with environment/profile pins): the profile must match the selected type and key, the response is verified with strict Ed25519 before it is accepted, and any failure returns an error with no plan. There is no fallback to another signer and no dual signing. It returns a new plan; the input plan is unchanged. Signing input: `"orbifabric.package.version-delivery-signature.v1" + LF + J(envelope without signature)`.

`plan.Source()` streams the planned tree into the existing codecs: `PublishDirectory(ctx, plan.Source(), host, l, VersionDeliverySupport())` and `WriteZIP(...)`. Documents come from the plan; each payload stream opens the committed object and fails with `OBJECT_HASH_MISMATCH` unless bytes and size match. Both codecs validate the representation before writing and accept only an exact delivery without an invalid signature; `PublishDirectory` reads the sealed pending tree back through the same check before no-overwrite publication. For ZIP, the Host verifies the sealed artifact with `VerifyVersionDelivery(NewZIPSource(...))` before publishing it. The ZIP digest is never stored inside the representation; Host delivery records keep `representation_id`, `representation_digest`, the representation signature IDs and the final artifact digest (PKG-VDELIV-062).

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

`Verify` recognizes a representation whenever its support names the capability; `VerifyVersionDelivery` is `Verify` with the capability added. Evaluation order (PKG-VDELIV-072): unsafe paths/archives; unsupported capabilities; declarations and HEAD (`INVALID_HEAD`; `unborn` is `INVALID_REPRESENTATION`); exact `.packtell/` tree (`INVALID_REPRESENTATION`, including `objects/` files, `metadata/`, `history/`, `evidence/`, other namespaces, other Versions); frozen capability coverage; namespace document schemas (`INVALID_SCHEMA` + `INVALID_REPRESENTATION`; an unknown `schema` value is never ignored); sealed context (`INVALID_METADATA`); descriptor binding (`REPRESENTATION_BINDING_MISMATCH`: Package/Version IDs, recomputed subject/manifest/content-commitment digests, exact sorted `version_signature_ids`, attachment digest); payload; VersionSignatures; representation signatures.

New `Result` dimensions: `representation`, `version_payload`, `representation_signature`, `representation_identity`, `sealed_context`; `history_completeness=NOT_APPLICABLE`; reason codes `VERSION_PAYLOAD_MISMATCH`, `REPRESENTATION_BINDING_MISMATCH`, `INVALID_REPRESENTATION`.

- Single version: `representation=SINGLE_VERSION`, `history_completeness=NOT_APPLICABLE` (never `FULL`), `working_state=NOT_CHECKED`, `evidence=ABSENT`. `committed_integrity` covers the target's manifest files at their payload paths only (`INVALID` wrong bytes, `UNAVAILABLE` missing); missing, altered or extra files/directories give `version_payload=MISMATCH`. `signature`/`identity` report included VersionSignatures only (trust purpose `orbifabric.package.version-signature.v2`); `representation_signature`/`representation_identity` report representation signers only (purpose `orbifabric.package.version-delivery-signature.v1`, `TRUSTED` only with no invalid representation signature). A VersionSignature trust rule, even for the same key, never makes the representation trusted. When structure is `INVALID`, payload/content/signature dimensions are `NOT_CHECKED`; on a binding mismatch `signature` is `ABSENT` without VersionSignature envelopes, otherwise `NOT_CHECKED`. `Verification.Delivery` keeps the read model, the item-by-item `PayloadComparison` and per-signature items; `Verification.Scope` is `VERSION_SCOPED{target}`.
- Any other recognized input: `representation=COMPLETE_PACKAGE`, the three representation dimensions `NOT_CHECKED`/`UNKNOWN`, all base dimensions unchanged, and `sealed_context` aggregated over every committed Version (`INVALID` > `NOT_CHECKED` > `VALID` > `ABSENT`; `NOT_CHECKED` when structure is `INVALID`), with per-Version states in `Verification.SealedContexts`. An `INVALID` sealed context adds `INVALID_METADATA` and changes no other dimension.

An exact delivery is accepted only when `ExactDelivery()`; a formal (signed) delivery additionally needs `FormalDelivery()`. An artifact with `representation_signature=ABSENT` is an unsigned copy.

### Trust purposes

The separation of `identity` and `representation_identity` holds only if the Host's `TrustPolicy` binds every rule to `TrustRequest.Purpose`: `orbifabric.package.version-signature.v2` for VersionSignatures and `orbifabric.package.version-delivery-signature.v1` (`VersionDeliverySignatureDomain`) for representation signatures. A policy keyed on the fingerprint alone would let a trusted VersionSignature key make a representation trusted, which PKG-VDELIV-061 forbids. `PinnedTrust(VersionSignatureTrustPin(fp), RepresentationTrustPin(fp2), …)` is a ready policy that matches purpose and fingerprint together and trusts nothing for any other purpose; Hosts with their own policy need a test equivalent to `vd-same-key-version-pinned` (`TestPinnedTrustIsPurposeBound`).

## Save as my Package (single-version source)

`PlanMaterializeVersion` (and `MaterializeVersionPayload`) accept a single-version representation when the support names the capability. The representation must verify as an exact delivery with no invalid signature (`OBJECT_HASH_MISMATCH`, `MISSING_OBJECT`, `VERSION_PAYLOAD_MISMATCH`, `BAD_SIGNATURE`, `REPRESENTATION_BINDING_MISMATCH` otherwise), and the requested Version must be its target. No full history is required or claimed: `MaterializationPlan.Source` is `SINGLE_VERSION`, and every `MaterializationEntry.SourcePath` is the verified payload path (committed object paths for full-history sources, whose `Source` is `COMPLETE_PACKAGE`). The plan's `PackageID`/`VersionID` are the sender's; a Host saving the tree as its own Package allocates new identities and must not fabricate ancestors (PKG-VDELIV-002).

## Conformance

The Version Delivery assets are a separate verbatim snapshot at `d6210ea` in `internal/specassets/vdelivery` (`conformance.VersionDeliverySpecCommit`, `conformance.VersionDeliveryAssets()`, SHA-256 pinned in `checksums.json`): the `d6210ea` conformance manifest, the 39 `vd-*` fixtures, the four chapter 12 schemas, the profile, `vectors/version-delivery.v1.json` (TEST ONLY keys) and `vocabularies/core.v2.json`. The base suite stays pinned at `181f9c2` (`conformance.SpecCommit`).

- `TestVersionDeliveryVerifierConformance`: every fixture of the `Version Delivery Verifier` level with `VersionDeliverySupport()` and the case's trust pins; all expected dimensions must be equal (including `NOT_CHECKED`), reason codes exactly equal for single-version results and a superset otherwise (PKG-CONTRACT-021). Result: 39/39.
- `TestVersionDeliveryCapabilityFallback`: `CompleteSupport()` on the same fixtures. Every fixture whose `format.json` requires the capability matches the manifest's `capability_fallback` result exactly; legacy-level fixtures keep their base expectations. `vd-zip-duplicate` is rejected as `UNSAFE_ARCHIVE` (recognition `UNSUPPORTED`) because unsafe archives precede capability evaluation (PKG-CONTRACT-021/PKG-VDELIV-072).
- Writer tests reproduce `vd-single-version-v3` and `vd-single-version-v1` byte for byte except the newly allocated `representation_id` and representation signature, check the golden representation digest/signing input, round-trip Directory and ZIP output and reject tampered sources.

## API compatibility

New fields in `Result`, `Verification`, `MaterializationEntry` (`SourcePath`) and `MaterializationPlan` (`Source`), and the new `VersionDeliveryRequest.HostCommitted`, break unkeyed composite literals in downstream code; use keyed literals.

## Not covered

Lineage of a scoped observation without HEAD (the Host's `HostCommitted` witness); privacy of attachment text (Host responsibility, PKG-VDELIV-040); ZIP artifact read-back before publication (Host step); importing a representation as a new Package beyond materialization planning; Linux-native Directory/ZIP Host runs and the seven-level Linux matrix for this module revision.
