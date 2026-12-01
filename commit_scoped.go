// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

// CommitOptions configures CommitVersion. The zero value reads every committed
// Version document (never an object) to derive the parent and reserved IDs, and
// hashes every Working payload file.
type CommitOptions struct {
	// Parent, when set, replaces ReadHistory with Host-registered facts. The
	// SDK then reads only format.json, package.json, HEAD and the parent's
	// version.json/manifest.json (none for an unborn HEAD); it opens no other
	// Version document, no verification/evidence file and no portable memory.
	// The Host is trusted for the lineage above the parent and for the
	// completeness of ParentFacts.KnownIDs; see that field for the consequence
	// of an incomplete set.
	Parent *ParentFacts
	// Working, when set, lets the Host skip hashing Working files it asserts
	// are unchanged. The skipped paths are returned as UncheckedWorking.
	Working *WorkingView
	// Entropy for new UUIDv7 identities; nil uses crypto/rand. A fixed source
	// is for deterministic tests only and must never be used in production.
	Entropy io.Reader
}

// ParentFacts are the Host's registered facts about the current HEAD chain.
type ParentFacts struct {
	// HEAD is the registered HEAD; it must equal CommitRequest.ExpectedHEAD
	// and the Root HEAD read inside the transaction.
	HEAD HEAD
	// Ordinal is the registered ordinal of the HEAD Version, 0 when unborn.
	// It must equal the ordinal in the parent's version.json.
	Ordinal int64
	// KnownIDs is the Package's complete historical identity reservation set:
	// the Package, every committed Version, every file/folder entry identity
	// ever committed (including entries removed before the parent) and every
	// signature/evidence ID. Portable-memory IDs are passed in
	// CommitRequest.ReservedIDs.
	//
	// The Host is trusted for completeness. The SDK rejects a set that omits
	// the Package, the parent Version or a parent manifest entry, or gives an
	// ID two kinds, but it cannot see older Versions. If an older identity is
	// missing, a Working entry may reuse it with another kind (or a non-entry
	// ID may become an entry); the freeze then succeeds and publishes an
	// immutable Version that full Verify reports INVALID, which cannot be
	// repaired. Hosts must therefore record the set in the same transaction
	// that registers each Version or attestation, enable Parent only after
	// the set is backfilled for the Package, and otherwise pass Parent == nil.
	KnownIDs []KnownID
}

// KnownIDKind classifies a reserved identity. Only file and folder identities
// may be carried by a Working entry; the other kinds are never entry IDs.
type KnownIDKind string

const (
	KnownPackage   KnownIDKind = "package"
	KnownVersion   KnownIDKind = "version"
	KnownFile      KnownIDKind = "file"
	KnownFolder    KnownIDKind = "folder"
	KnownSignature KnownIDKind = "signature"
	KnownEvidence  KnownIDKind = "evidence"
)

type KnownID struct {
	ID   UUID
	Kind KnownIDKind
}

// WorkingView is a bounded Host observation of the Working Tree. The entries
// themselves are still the transaction's List result and identities are still
// CommitRequest.Tracking; Unchanged maps a payload file path to the Host index
// fact for a file the Host asserts has not changed. A file whose listed size
// differs from its fact is hashed as usual. A new object is still verified while
// it is staged and a reused object is still hashed in place, so a stale fact
// can only select which bytes are frozen, never admit bytes that disagree with
// their ContentID.
//
// The Host is trusted that each same-size Unchanged file still has the stated
// ContentID. If it does not, the freeze records the indexed content for that
// path instead of the current bytes (which a later Scan reports as DIRTY).
// Hosts must not present the new Version as matching the current Working bytes
// for CommitResult.UncheckedWorking paths, and must keep or surface that list.
type WorkingView struct {
	Unchanged map[string]ContentObjectRef
}

// CommitHistorySource names where CommitVersion took its parent facts from.
type CommitHistorySource string

const (
	HistoryFromDocuments CommitHistorySource = "VERSION_DOCUMENTS"
	HistoryFromHostFacts CommitHistorySource = "HOST_FACTS"
)

// CommitResult is a published Version together with exactly what was checked.
type CommitResult struct {
	Committed CommittedVersion
	// Scope is VERSION_SCOPED{new Version} for CommitVersion. It never states
	// anything about objects referenced only by other Versions.
	Scope         VerificationScope
	Content       VerifiedContentSet
	HistorySource CommitHistorySource
	// UncheckedWorking lists Working paths whose ContentID came from the
	// WorkingView instead of being hashed during this commit.
	UncheckedWorking []string
}

// VerifiedContentSet is the distinct (ContentID, size) set referenced by the
// new manifest, every member of which was hashed during the commit.
type VerifiedContentSet struct {
	Refs   []ContentObjectRef // sorted by ContentID
	Count  int
	Digest string             // ContentSetDigest(Refs)
	Reused []ContentObjectRef // existing objects hashed in place, not written
	Staged []ContentObjectRef // new objects hashed while staged from Working
}

var (
	// ErrExistingObjectCorrupt: a committed object the new Version reuses has
	// bytes or a size that disagree with its ContentID.
	ErrExistingObjectCorrupt = errors.New("existing committed object is corrupt")
	// ErrExistingObjectUnavailable: a committed object the new Version reuses
	// is listed but cannot be opened or read.
	ErrExistingObjectUnavailable = errors.New("existing committed object is unavailable")
)

// ExistingObjectError reports a reused object that failed verification. It
// matches errors.Is(err, Reason) and errors.As(err, **ProtocolError) with
// OBJECT_HASH_MISMATCH (corrupt) or MISSING_OBJECT (unavailable).
type ExistingObjectError struct {
	Ref    ContentObjectRef
	Reason error
	Err    error
}

func (e *ExistingObjectError) Error() string {
	return e.Reason.Error() + " (" + string(e.Ref.ContentID) + "): " + e.Err.Error()
}
func (e *ExistingObjectError) Unwrap() []error { return []error{e.Reason, e.Err} }

// ContentSetDigest returns the size and digest of a (ContentID, size) set.
// Duplicates of the same pair collapse; one ContentID with two sizes is an
// error. The digest is "sha256:" + lowercase hex SHA-256 of the UTF-8 lines
// "<content_id> <decimal size>\n" for every distinct pair in ascending
// ContentID byte order, with no header or trailer. The empty set hashes zero
// bytes. It is the value Hosts record as a verified content-set digest.
func ContentSetDigest(refs []ContentObjectRef) (int, string, error) {
	ordered := slices.Clone(refs)
	sortContentRefs(ordered)
	h := sha256.New()
	count := 0
	for i, ref := range ordered {
		if err := ref.ContentID.Validate(); err != nil {
			return 0, "", err
		}
		if ref.Size < 0 || ref.Size > MaxProtocolInteger {
			return 0, "", schemaError("invalid content size")
		}
		if i > 0 && ordered[i-1].ContentID == ref.ContentID {
			if ordered[i-1].Size != ref.Size {
				return 0, "", schemaError("ContentID has unequal sizes")
			}
			continue
		}
		count++
		_, _ = io.WriteString(h, string(ref.ContentID)+" "+strconv.FormatInt(ref.Size, 10)+"\n")
	}
	return count, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func (o CommitOptions) validate(expected HEAD) error {
	if p := o.Parent; p != nil {
		if err := p.HEAD.Validate(); err != nil {
			return err
		}
		if p.HEAD != expected {
			return schemaError("Host parent facts disagree with ExpectedHEAD")
		}
		if p.Ordinal < 0 || p.Ordinal > MaxProtocolInteger || (p.HEAD == UnbornHEAD) != (p.Ordinal == 0) {
			return schemaError("invalid Host parent ordinal")
		}
	}
	if w := o.Working; w != nil {
		for path, ref := range w.Unchanged {
			if path == "" {
				return schemaError("Working view names an empty path")
			}
			if err := ref.ContentID.Validate(); err != nil {
				return err
			}
			if ref.Size < 0 || ref.Size > MaxProtocolInteger {
				return schemaError("invalid Working view size")
			}
		}
	}
	return nil
}

// commitBase is everything prepareCommit needs to know about committed history.
type commitBase struct {
	root       RootInspection
	old        map[UUID]Entry // latest known facts of every entry identity
	nonEntries map[UUID]bool
	ids        []UUID // identities the generator must not produce
	inventory  *IdentityInventory
	contents   map[ContentID]int64 // committed (ContentID, size) known from documents
}

func baseFromHistory(ctx context.Context, h History, reserved []UUID, l Limits) (commitBase, error) {
	old := map[UUID]Entry{}
	nonEntries := map[UUID]bool{UUID(h.Root.Package.PackageID): true}
	for _, v := range h.Versions {
		nonEntries[UUID(v.Version.VersionID)] = true
		for _, e := range v.Manifest.Entries {
			old[e.ID()] = e
		}
	}
	for _, id := range reserved {
		if err := id.Validate(); err != nil {
			return commitBase{}, err
		}
		if _, entry := old[id]; !entry {
			nonEntries[id] = true
		}
	}
	ids := append(h.KnownIDs(), reserved...)
	// Existing envelope/delivery IDs are already explicit in control paths.
	for _, entry := range h.Root.Entries {
		if !strings.HasPrefix(entry.Path, ".packtell/verification/") && !strings.HasPrefix(entry.Path, ".packtell/evidence/") {
			continue
		}
		for _, part := range strings.Split(entry.Path, "/") {
			part = strings.TrimSuffix(part, ".json")
			if validUUID(part) {
				id := UUID(part)
				ids = append(ids, id)
				if _, entryID := old[id]; !entryID {
					nonEntries[id] = true
				}
			}
		}
	}
	inventory, err := NewIdentityInventory(h.Root.Package.PackageID)
	if err != nil {
		return commitBase{}, err
	}
	for _, v := range h.Versions {
		if err = inventory.Observe(ctx, v.Manifest, l); err != nil {
			return commitBase{}, err
		}
	}
	contents := map[ContentID]int64{}
	for _, ref := range h.Contents {
		contents[ref.ContentID] = ref.Size
	}
	return commitBase{root: h.Root, old: old, nonEntries: nonEntries, ids: ids, inventory: inventory, contents: contents}, nil
}

func baseFromParentFacts(ctx context.Context, root RootInspection, facts ParentFacts, reserved []UUID, l Limits) (commitBase, error) {
	if err := CheckExpectedHEAD(facts.HEAD, root.HEAD); err != nil {
		return commitBase{}, err
	}
	packageID := root.Package.PackageID
	if root.HeadVersion != nil {
		if root.HeadVersion.Ordinal != facts.Ordinal {
			return commitBase{}, schemaError("Host parent ordinal disagrees with the parent Version")
		}
		for _, capability := range root.HeadVersion.RequiredCapabilities {
			if !slices.Contains(root.Format.RequiredCapabilities, capability) {
				return commitBase{}, schemaError("current format omits historical required capability")
			}
		}
	}
	// Allocation bound only. Parity with ReadHistory is the distinct
	// file/folder count checked below (IdentityInventory, MaxEntries); the
	// non-entry IDs (Package, Versions, signatures, evidence) each name a
	// listed control path, which the Root listing already bounds by MaxEntries.
	if len(facts.KnownIDs) > 2*l.MaxEntries {
		return commitBase{}, protocolError(ReasonResourceLimit, "known identity list")
	}
	kinds := map[UUID]KnownIDKind{}
	for _, known := range facts.KnownIDs {
		if err := ctx.Err(); err != nil {
			return commitBase{}, err
		}
		if err := known.ID.Validate(); err != nil {
			return commitBase{}, err
		}
		switch known.Kind {
		case KnownPackage, KnownVersion, KnownFile, KnownFolder, KnownSignature, KnownEvidence:
		default:
			return commitBase{}, schemaError("unknown identity kind")
		}
		if prior, ok := kinds[known.ID]; ok && prior != known.Kind {
			return commitBase{}, schemaError("known identity has two kinds")
		}
		kinds[known.ID] = known.Kind
	}
	// The SDK cannot prove the set complete without reading history, but it
	// rejects a set that omits what the documents it already opened name.
	require := func(id UUID, kind KnownIDKind) error {
		prior, ok := kinds[id]
		if !ok {
			return schemaError("Host known IDs omit an identity of the parent Version")
		}
		if prior != kind {
			return schemaError("known identity has two kinds")
		}
		return nil
	}
	if root.HeadVersion != nil {
		if err := require(UUID(packageID), KnownPackage); err != nil {
			return commitBase{}, err
		}
		if err := require(UUID(root.HeadVersion.VersionID), KnownVersion); err != nil {
			return commitBase{}, err
		}
		for _, e := range root.HeadManifest.Entries {
			if err := require(e.ID(), KnownIDKind(e.Kind)); err != nil {
				return commitBase{}, err
			}
		}
	} else if prior, ok := kinds[UUID(packageID)]; ok && prior != KnownPackage {
		return commitBase{}, schemaError("known identity has two kinds")
	} else {
		kinds[UUID(packageID)] = KnownPackage
	}
	old := map[UUID]Entry{}
	nonEntries := map[UUID]bool{}
	ids := make([]UUID, 0, len(kinds)+len(reserved))
	inventory, err := NewIdentityInventory(packageID)
	if err != nil {
		return commitBase{}, err
	}
	for id, kind := range kinds {
		ids = append(ids, id)
		if kind == KnownFile || kind == KnownFolder {
			old[id] = Entry{Kind: string(kind)}
			inventory.kinds[id] = string(kind)
		} else {
			nonEntries[id] = true
		}
	}
	if len(inventory.kinds) > l.MaxEntries {
		return commitBase{}, protocolError(ReasonResourceLimit, "historical entity count")
	}
	contents := map[ContentID]int64{}
	if root.HeadManifest != nil {
		if err = inventory.Observe(ctx, *root.HeadManifest, l); err != nil {
			return commitBase{}, err
		}
		for _, e := range root.HeadManifest.Entries {
			old[e.ID()] = e
			if e.Kind == "file" {
				contents[e.ContentID] = e.Size
			}
		}
	}
	for _, id := range reserved {
		if err = id.Validate(); err != nil {
			return commitBase{}, err
		}
		if _, entry := old[id]; !entry {
			nonEntries[id] = true
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return commitBase{root: root, old: old, nonEntries: nonEntries, ids: ids, inventory: inventory, contents: contents}, nil
}

// stageReferencedContent verifies every distinct object of the new manifest:
// reused committed objects are hashed in place first, then new objects are
// staged from Working with their hash checked before the stream is closed.
// committed holds sizes recorded by Version documents; existing additionally
// holds listed object files. Only a document size conflict is a schema error:
// an object file whose listed size disagrees is hashed against the committed
// size and so reports ErrExistingObjectCorrupt.
func stageReferencedContent(ctx context.Context, tx CommitTransaction, manifest Manifest, paths map[UUID]string, committed, existing map[ContentID]int64, l Limits) (VerifiedContentSet, error) {
	refs := map[ContentID]ContentObjectRef{}
	source := map[ContentID]string{}
	for _, e := range manifest.Entries {
		if e.Kind != "file" {
			continue
		}
		if prior, seen := refs[e.ContentID]; seen {
			if prior.Size != e.Size {
				return VerifiedContentSet{}, schemaError("manifest ContentID has unequal sizes")
			}
			continue
		}
		refs[e.ContentID] = ContentObjectRef{e.ContentID, e.Size}
		source[e.ContentID] = paths[e.ID()]
	}
	out := VerifiedContentSet{Refs: make([]ContentObjectRef, 0, len(refs)), Reused: []ContentObjectRef{}, Staged: []ContentObjectRef{}}
	for _, ref := range refs {
		out.Refs = append(out.Refs, ref)
	}
	sortContentRefs(out.Refs)
	for _, ref := range out.Refs {
		if _, known := existing[ref.ContentID]; !known {
			continue
		}
		if size, recorded := committed[ref.ContentID]; recorded && size != ref.Size {
			return VerifiedContentSet{}, schemaError("new manifest changes historical ContentID size")
		}
		if err := verifyExistingObject(ctx, tx, ref, l); err != nil {
			return VerifiedContentSet{}, err
		}
		out.Reused = append(out.Reused, ref)
	}
	for _, ref := range out.Refs {
		if _, known := existing[ref.ContentID]; known {
			continue
		}
		if err := stageWorkingObject(ctx, tx, source[ref.ContentID], ref, l); err != nil {
			return VerifiedContentSet{}, err
		}
		out.Staged = append(out.Staged, ref)
	}
	var err error
	out.Count, out.Digest, err = ContentSetDigest(out.Refs)
	return out, err
}

func verifyExistingObject(ctx context.Context, source TreeReader, ref ContentObjectRef, l Limits) error {
	path, err := ref.ObjectPath()
	if err != nil {
		return err
	}
	var p *ProtocolError
	policy := func(err error) bool {
		return errors.As(err, &p) && (p.Code == ReasonResourceLimit || p.Code == ReasonUnsafeArchive)
	}
	unavailable := func(cause error) error {
		return &ExistingObjectError{Ref: ref, Reason: ErrExistingObjectUnavailable, Err: errors.Join(protocolError(ReasonMissingObject, "reused committed object is unavailable"), cause)}
	}
	r, err := source.Open(ctx, path)
	if err != nil || r == nil {
		if r != nil {
			_ = r.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if policy(err) {
			return err
		}
		if err == nil {
			err = errors.New("missing object stream")
		}
		return unavailable(err)
	}
	verifyErr := CopyVerifiedContent(ctx, io.Discard, r, ref.ContentID, ref.Size, l)
	closeErr := r.Close()
	if verifyErr == nil && closeErr == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if policy(verifyErr) || policy(closeErr) {
		return errors.Join(verifyErr, closeErr)
	}
	if errors.As(verifyErr, &p) && p.Code == ReasonObjectHashMismatch {
		return &ExistingObjectError{Ref: ref, Reason: ErrExistingObjectCorrupt, Err: verifyErr}
	}
	return unavailable(errors.Join(verifyErr, closeErr))
}
