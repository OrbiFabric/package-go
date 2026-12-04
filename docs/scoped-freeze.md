# Referenced-scope freeze, sealed context and memory encoding

Tracking: [package-go#28](https://github.com/OrbiFabric/package-go/issues/28). Spec: package-spec `d6210ea230a629d550eab3ab741593c5645463b8` (sealed context, PKG-VDELIV-050..052). The embedded conformance assets stay at `181f9c2048b7cad346044a6fa4a15096166e83d4`. APIs remain provisional.

`Commit` is unchanged except that it now also rejects a `sealed-context.v1` value that fails its schema or PKG-VDELIV-051 (see below): every freeze still reads all Version documents and hashes every committed object. `Verify` with `Committed == nil` is unchanged and remains the full proof for user-initiated verification, full export and backup. `CommittedScope.Except` (PR #27) is not part of this design and is not proof that a new Version's content was verified.

## API

```go
func CommitVersion(ctx, host CommitHost, req CommitRequest, opts CommitOptions, l Limits, s CapabilitySupport) (CommitResult, error)

type CommitOptions struct {
    Parent  *ParentFacts  // Host-registered HEAD, ordinal and known IDs; nil = read Version documents
    Working *WorkingView  // Host index facts for unchanged Working files; nil = hash every file
    Entropy io.Reader     // nil = crypto/rand; fixed sources are for tests only
}
type ParentFacts struct { HEAD HEAD; Ordinal int64; KnownIDs []KnownID }
type KnownID struct { ID UUID; Kind KnownIDKind } // package|version|file|folder|signature|evidence
type WorkingView struct { Unchanged map[string]ContentObjectRef } // path -> index fact

type CommitResult struct {
    Committed        CommittedVersion
    Scope            VerificationScope   // VERSION_SCOPED{new Version}
    Content          VerifiedContentSet  // Refs, Count, Digest, Reused, Staged
    HistorySource    CommitHistorySource // VERSION_DOCUMENTS | HOST_FACTS
    UncheckedWorking []string            // paths taken from WorkingView, not hashed
}
var ErrExistingObjectCorrupt, ErrExistingObjectUnavailable error // via *ExistingObjectError
func ContentSetDigest(refs []ContentObjectRef) (count int, digest string, err error)

type VerificationScope struct { Kind ScopeKind; Versions []VersionID } // COMPLETE | VERSION_SCOPED
// Verification.Scope is set by Verify.

const SealedContextKey = "orbifabric.package.sealed-context"
type SealedContext struct { Notes []SealedNote; Tags []string; References []SealedReference }
func (c SealedContext) Sorted() SealedContext
func (s *SealedMetadata) SetSealedContext(c SealedContext) error
func ReadSealedContext(ctx, v Version, m Manifest, l Limits) (*SealedContext, SealedContextState, error)

func EncodePortableMemory(ctx, m PortableMemory, l Limits) (map[string][]byte, error)
func PortableMemoryPaths() []string
```

## What a scoped freeze verifies

The verified set is exactly the distinct `(ContentID, size)` pairs of the new manifest's file entries.

- A pair not yet committed is copied from Working through `StageObject`; its SHA-256 and size are checked before the stream is closed, as in `Commit`.
- A pair already committed (named by a parent manifest entry or by an object file in the transaction listing) is opened in place through the transaction's `TreeReader` and fully hashed against the committed size. Existence or size alone is never accepted. Wrong bytes or size, including a truncated or extended object file whose listed size disagrees, fail with `ErrExistingObjectCorrupt` (`OBJECT_HASH_MISMATCH`); only a conflict between Version-document sizes is `INVALID_SCHEMA`; an unreadable object fails with `ErrExistingObjectUnavailable` (`MISSING_OBJECT`). Reused objects are checked before any new object is staged, and a failure aborts the transaction: no Version is staged and HEAD does not move.
- Objects referenced only by other Versions, and unreferenced extra objects, are never opened. Their corruption neither blocks nor is detected by a freeze.

`CommitResult.Content` lists the set, the reused/staged split and `ContentSetDigest(Refs)`: `"sha256:" + hex(SHA-256(lines))`, where each distinct pair contributes the line `<content_id> <decimal size>\n` in ascending ContentID byte order, with no header (the empty set hashes zero bytes). A Host records `Count`/`Digest` as the verified content set of the new Version, for example Packtell's `package_version_record.verified_content_count` / `verified_content_set_digest` with scope `freeze_reference_set`.

`Scope` is `VERSION_SCOPED{new Version}`. It says nothing about other Versions' objects. Callers must not infer full-history validity from a successful freeze, from reason code `OK`, or from any `VALID` sub-result. Only `Verify` with a `COMPLETE` scope and `HistoryCompleteness == FULL` makes a whole-Package statement, and only for that observation.

## Host parent facts

Without `Parent`, `CommitVersion` reads every Version document and the portable memory documents (never an object) exactly as `Commit` does, to derive the parent, ordinal and reserved identities.

With `Parent`, the SDK reads only `format.json`, `package.json`, `HEAD` and the parent's `version.json`/`manifest.json` (none when unborn). It checks that `Parent.HEAD` equals `ExpectedHEAD` and the Root HEAD, that `Parent.Ordinal` equals the parent's ordinal (0 exactly when unborn), that no identity appears with two kinds, and that `KnownIDs` contains, with the right kind, the Package, the parent Version and every parent manifest entry (a set demonstrably incomplete against the documents it opened is rejected). Portable-memory IDs go in `CommitRequest.ReservedIDs`. A Working identity may reuse only a file or folder ID of the same kind. With the same Working state and entropy, the produced `version.json` and `manifest.json` bytes are identical to the document-reading path.

What the Host is trusted for, and what happens if it is wrong:

- **Lineage above the parent.** The SDK does not read older Versions; the Host's registered chain is authoritative.
- **Completeness of `KnownIDs`.** It must hold every Package, Version, file/folder entry (including entries removed before the parent) and signature/evidence ID ever committed. The SDK cannot detect an omitted older identity. A Working entry may then reuse that ID with another kind, or a non-entry ID may become an entry; the freeze succeeds and publishes an immutable Version that a full `Verify` reports `INVALID` (`INVALID_SCHEMA`), and history cannot be repaired. Hosts must therefore write the set in the same transaction that registers each Version or attestation, enable `Parent` for a Package only after its set is backfilled, and otherwise pass `Parent == nil`. `TestIncompleteKnownIDsAreTheHostsResponsibility` pins this boundary.
- **Portable-memory IDs** passed in `ReservedIDs`; omitting one can likewise let a new entry collide with a portable identity.

One difference is inherent: an entry identity reintroduced from a Version older than the parent inherits no entry-level extension fields from that older Version, because older manifests are not read. Identities present in the parent keep their extension fields as before.

## Working view

The Working entries are still the transaction's `List` result and identities are still `CommitRequest.Tracking`. For a path in `WorkingView.Unchanged` whose listed size equals the fact, the SDK uses the fact's ContentID without reading the file and returns the path in `UncheckedWorking`; a size mismatch is hashed normally and a fact for an absent path is rejected. The freeze still never publishes bytes that disagree with their ContentID (new objects are verified while staged, reused objects in place); an incorrect same-size fact can only make the new Version record the Host's indexed content for that path instead of the current bytes (a later `Scan` then reports `DIRTY`). The Host is trusted for these facts: it must not present the new Version as matching the current Working bytes for `UncheckedWorking` paths, and must keep or surface that list. `Scan` ignores this option.

## Host transaction mapping

`CommitTransaction` is unchanged. A Host task core maps it to its own steps: `StageObject` + successful close = staged new object (to be appended without re-hashing); in-place reuse verification is the existing-object branch of an append step and writes nothing; `StageVersion` = writing the two Version documents into a new, non-replacing Version directory; `PublishHEAD` = HEAD last, the only overwrite. Objects the transaction listing omits are treated as new: the Host must then verify an already-present object file instead of replacing it.

## Sealed context

`SetSealedContext` writes `sealed_metadata.extensions["orbifabric.package.sealed-context"]` (`sealed-context.v1`) after checking the closed schema, UUIDv7 IDs, notes sorted unique by `note_id`, tags non-empty, without leading or trailing ECMA-262 `\s` whitespace (as the schema pattern; U+0085 is not whitespace there), NFC and sorted unique by UTF-8 bytes, and references sorted unique by canonical JSON bytes. `Sorted()` produces that order; nothing is deduplicated, normalized or rescoped automatically.

`Commit` and `CommitVersion` additionally check PKG-VDELIV-051 against the new Version before staging anything: an `internal` note target must resolve in the new Version (its Package, itself, or a same-kind manifest entry) and an `external` one must not (for example a removed file or an earlier Version); a reference is `internal` exactly when it names this Package and no other Version. Violations fail with `INVALID_METADATA`. A value with another schema is preserved byte-for-byte and not checked.

`ReadSealedContext` returns `ABSENT`, `VALID`, `NOT_CHECKED` (unknown schema) or `INVALID` (`INVALID_METADATA`, never to be displayed as frozen context). A Verifier whose support names the Version Delivery capability reports the independent `sealed_context` dimension; see [version delivery](version-delivery.md).

## Portable memory encoder

`EncodePortableMemory` returns the five documents keyed by `PortableMemoryPaths()`, byte-identical to what `PlanPortableMemoryUpdate` proposes for the same value, after each document passes its closed schema. It does not check references to committed history, append-only rules or Host fact policy, and it writes nothing.

## Not verified here

Lineage beyond the parent and the completeness of `KnownIDs` under `Parent`; Working bytes listed in `UncheckedWorking`; objects outside the new manifest; signatures and evidence; portable memory under `Parent`. The `vd-*` Version Delivery conformance cases run against their own asset snapshot (now at `b5345575`); see [version delivery](version-delivery.md).
