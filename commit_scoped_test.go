// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	pkg "github.com/orbifabric/package-go"
)

// countingEntropy is a deterministic test-only UUID entropy stream.
type countingEntropy struct {
	n   uint64
	buf []byte
}

func (c *countingEntropy) Read(p []byte) (int, error) {
	for len(c.buf) < len(p) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], c.n)
		c.n++
		sum := sha256.Sum256(b[:])
		c.buf = append(c.buf, sum[:]...)
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func cloneSource(s *memorySource) *memorySource {
	out := &memorySource{entries: slices.Clone(s.entries), data: map[string][]byte{}}
	for p, b := range s.data {
		out.data[p] = bytes.Clone(b)
	}
	return out
}

func objectPath(t *testing.T, b []byte) string {
	t.Helper()
	p, err := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes(b), Size: int64(len(b))}.ObjectPath()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func headOf(t *testing.T, s *memorySource) pkg.HEAD {
	t.Helper()
	h, err := pkg.ReadHEAD(context.Background(), bytes.NewReader(s.data[".packtell/HEAD"]))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// historyFixture builds V1 {hello.txt}, V2 {hello.txt, old.txt}, V3 {hello.txt}
// so that old.txt's object is referenced only by V2.
func historyFixture(t *testing.T) *memorySource {
	t.Helper()
	s := treeFixture(t, "core-minimal")
	s.addFile("old.txt", []byte("only in V2\n"))
	if _, err := pkg.Commit(context.Background(), newCommitHost(s), request(headOf(t, s)), pkg.DefaultLimits(), supportAllVocabulary()); err != nil {
		t.Fatal(err)
	}
	s.remove("old.txt")
	if _, err := pkg.Commit(context.Background(), newCommitHost(s), request(headOf(t, s)), pkg.DefaultLimits(), supportAllVocabulary()); err != nil {
		t.Fatal(err)
	}
	return s
}

// hostFacts plays the Host's registered version index: in Packtell these
// facts come from package_version_record and package_known_entity_id.
func hostFacts(t *testing.T, s *memorySource) pkg.ParentFacts {
	t.Helper()
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	facts := pkg.ParentFacts{HEAD: h.Root.HEAD, KnownIDs: []pkg.KnownID{{ID: pkg.UUID(h.Root.Package.PackageID), Kind: pkg.KnownPackage}}}
	for _, v := range h.Versions {
		facts.Ordinal = v.Version.Ordinal
		facts.KnownIDs = append(facts.KnownIDs, pkg.KnownID{ID: pkg.UUID(v.Version.VersionID), Kind: pkg.KnownVersion})
		for _, e := range v.Manifest.Entries {
			facts.KnownIDs = append(facts.KnownIDs, pkg.KnownID{ID: e.ID(), Kind: pkg.KnownIDKind(e.Kind)})
		}
	}
	return facts
}

func flipByte(s *memorySource, p string) {
	b := bytes.Clone(s.data[p])
	b[0] ^= 1
	s.data[p] = b
}

func controlSnapshot(s *memorySource) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range s.data {
		if strings.HasPrefix(p, ".packtell/") {
			out[p] = bytes.Clone(b)
		}
	}
	return out
}

type freezeMode struct {
	name  string
	facts bool
}

var freezeModes = []freezeMode{{"version-documents", false}, {"host-facts", true}}

func freezeOptions(t *testing.T, s *memorySource, mode freezeMode) pkg.CommitOptions {
	t.Helper()
	if !mode.facts {
		return pkg.CommitOptions{}
	}
	facts := hostFacts(t, s)
	return pkg.CommitOptions{Parent: &facts}
}

// The scoped freeze hashes exactly the distinct objects the new manifest
// references, including reused ones, and never opens an object referenced
// only by an older Version, even when that object is corrupt.
func TestCommitVersionVerifiesExactlyTheReferencedObjects(t *testing.T) {
	for _, mode := range freezeModes {
		t.Run(mode.name, func(t *testing.T) {
			s := historyFixture(t)
			history, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
			if err != nil || len(history.Versions) != 3 {
				t.Fatal("fixture history", err)
			}
			unrelated := objectPath(t, []byte("only in V2\n"))
			flipByte(s, unrelated) // same length, referenced only by V2
			hello, added := objectPath(t, []byte("hello\n")), objectPath(t, []byte("fresh\n"))
			s.addFile("added.txt", []byte("fresh\n"))
			options := freezeOptions(t, s, mode)
			s.opens = nil
			out, err := pkg.CommitVersion(context.Background(), newCommitHost(s), request(headOf(t, s)), options, pkg.DefaultLimits(), supportAllVocabulary())
			if err != nil {
				t.Fatal(err)
			}
			if got := objectsOpened(s); len(got) != 1 || !got[hello] {
				t.Fatalf("opened objects %v, want only the reused %s", got, hello)
			}
			if _, ok := s.data[added]; !ok {
				t.Fatal("new object was not published")
			}
			want := []pkg.ContentObjectRef{{ContentID: pkg.ContentIDForBytes([]byte("hello\n")), Size: 6}, {ContentID: pkg.ContentIDForBytes([]byte("fresh\n")), Size: 6}}
			slices.SortFunc(want, func(a, b pkg.ContentObjectRef) int { return strings.Compare(string(a.ContentID), string(b.ContentID)) })
			count, digest, err := pkg.ContentSetDigest(want)
			if err != nil || !reflect.DeepEqual(out.Content.Refs, want) || out.Content.Count != 2 || count != 2 || out.Content.Digest != digest {
				t.Fatalf("verified set %+v, want %v %s", out.Content, want, digest)
			}
			if len(out.Content.Reused) != 1 || out.Content.Reused[0].ContentID != pkg.ContentIDForBytes([]byte("hello\n")) || len(out.Content.Staged) != 1 || out.Content.Staged[0].ContentID != pkg.ContentIDForBytes([]byte("fresh\n")) {
				t.Fatalf("reused/staged split %+v", out.Content)
			}
			if out.Scope.Kind != pkg.ScopeVersionScoped || out.Scope.IsComplete() || !reflect.DeepEqual(out.Scope.Versions, []pkg.VersionID{out.Committed.Version.VersionID}) {
				t.Fatalf("scope %+v", out.Scope)
			}
			if headOf(t, s) != pkg.HEAD(out.Committed.Version.VersionID) || out.Committed.Version.Ordinal != 4 {
				t.Fatal("HEAD not published last as the fourth Version")
			}
			parent := history.Versions[2].Version.VersionID
			for _, p := range s.opens {
				if !strings.HasPrefix(p, ".packtell/versions/") {
					continue
				}
				if mode.facts && !strings.HasPrefix(p, ".packtell/versions/"+string(parent)+"/") {
					t.Fatalf("Host-facts freeze opened a non-parent Version document %s", p)
				}
			}
			if mode.facts {
				if out.HistorySource != pkg.HistoryFromHostFacts {
					t.Fatal("history source", out.HistorySource)
				}
				for _, p := range s.opens {
					if strings.HasPrefix(p, ".packtell/metadata/") || strings.HasPrefix(p, ".packtell/history/") {
						t.Fatalf("Host-facts freeze opened %s", p)
					}
				}
			} else if out.HistorySource != pkg.HistoryFromDocuments {
				t.Fatal("history source", out.HistorySource)
			}
		})
	}
}

// A same-length corruption of a reused object is never accepted by size: the
// freeze fails with ErrExistingObjectCorrupt and publishes nothing.
func TestCommitVersionRejectsCorruptReusedObject(t *testing.T) {
	for _, mode := range freezeModes {
		t.Run(mode.name, func(t *testing.T) {
			s := historyFixture(t)
			hello := objectPath(t, []byte("hello\n"))
			flipByte(s, hello)
			s.addFile("added.txt", []byte("fresh\n"))
			options := freezeOptions(t, s, mode)
			before := controlSnapshot(s)
			head := headOf(t, s)
			host := newCommitHost(s)
			_, err := pkg.CommitVersion(context.Background(), host, request(head), options, pkg.DefaultLimits(), supportAllVocabulary())
			var existing *pkg.ExistingObjectError
			var p *pkg.ProtocolError
			if !errors.Is(err, pkg.ErrExistingObjectCorrupt) || !errors.As(err, &existing) || existing.Ref.ContentID != pkg.ContentIDForBytes([]byte("hello\n")) || !errors.As(err, &p) || p.Code != pkg.ReasonObjectHashMismatch {
				t.Fatalf("corrupt reused object: %v", err)
			}
			if !reflect.DeepEqual(controlSnapshot(s), before) || headOf(t, s) != head {
				t.Fatal("rejected freeze changed HEAD, Versions or objects")
			}
			if slices.Contains(host.operations, "publish") || slices.Contains(host.operations, "version-stage") || !slices.Contains(host.operations, "abort") {
				t.Fatalf("operations %v", host.operations)
			}
			// A truncated reused object (listed with its short size) is the
			// same corruption, not a schema error.
			s = historyFixture(t)
			s.setFile(hello, []byte("hel"))
			s.addFile("added.txt", []byte("fresh\n"))
			options = freezeOptions(t, s, mode)
			before = controlSnapshot(s)
			host = newCommitHost(s)
			_, err = pkg.CommitVersion(context.Background(), host, request(headOf(t, s)), options, pkg.DefaultLimits(), supportAllVocabulary())
			if !errors.Is(err, pkg.ErrExistingObjectCorrupt) || !errors.As(err, &p) || p.Code != pkg.ReasonObjectHashMismatch || !reflect.DeepEqual(controlSnapshot(s), before) || slices.Contains(host.operations, "publish") {
				t.Fatalf("truncated reused object: %v", err)
			}
			// A missing reused object is a different, also blocking, failure.
			s = historyFixture(t)
			s.remove(hello)
			options = freezeOptions(t, s, mode)
			s.entries = append(s.entries, pkg.TreeEntry{Path: hello, Kind: "file", Size: 6}) // listed but unreadable
			_, err = pkg.CommitVersion(context.Background(), newCommitHost(s), request(headOf(t, s)), options, pkg.DefaultLimits(), supportAllVocabulary())
			if !errors.Is(err, pkg.ErrExistingObjectUnavailable) || !errors.As(err, &p) || p.Code != pkg.ReasonMissingObject {
				t.Fatalf("unavailable reused object: %v", err)
			}
		})
	}
}

// Host-supplied parent facts yield byte-identical Version documents to the
// legacy all-history path and to the document-reading scoped path.
func TestHostParentFactsMatchLegacyDocuments(t *testing.T) {
	base := historyFixture(t)
	base.setFile("hello.txt", []byte("hello again\n"))
	base.entries = append(base.entries, pkg.TreeEntry{Path: "folder", Kind: "directory"})
	base.addFile("folder/item.txt", []byte("item\n"))
	r := request(headOf(t, base))
	r.ManifestExtra = map[string]any{"org.example": "kept"}
	documents := func(s *memorySource, id pkg.VersionID) [2][]byte {
		dir := ".packtell/versions/" + string(id) + "/"
		return [2][]byte{s.data[dir+"version.json"], s.data[dir+"manifest.json"]}
	}

	legacy := cloneSource(base)
	legacyRecord, err := pkg.CommitLegacyWithEntropyForTest(context.Background(), newCommitHost(legacy), r, &countingEntropy{}, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	want := documents(legacy, legacyRecord.Version.VersionID)
	for _, mode := range freezeModes {
		s := cloneSource(base)
		options := freezeOptions(t, s, mode)
		options.Entropy = &countingEntropy{}
		out, err := pkg.CommitVersion(context.Background(), newCommitHost(s), r, options, pkg.DefaultLimits(), supportAllVocabulary())
		if err != nil {
			t.Fatal(mode.name, err)
		}
		got := documents(s, out.Committed.Version.VersionID)
		if len(want[0]) == 0 || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) || !reflect.DeepEqual(out.Committed, legacyRecord) {
			t.Fatalf("%s documents differ from legacy:\n%s\n%s\n%s\n%s", mode.name, got[0], want[0], got[1], want[1])
		}
	}
}

// Host facts are cross-checked against the parent documents and Working IDs.
func TestHostParentFactsAreChecked(t *testing.T) {
	cases := map[string]func(*pkg.ParentFacts, *pkg.CommitRequest){
		"ordinal":        func(f *pkg.ParentFacts, _ *pkg.CommitRequest) { f.Ordinal++ },
		"head":           func(f *pkg.ParentFacts, _ *pkg.CommitRequest) { f.HEAD = pkg.HEAD(versionID) },
		"unborn ordinal": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) { f.Ordinal = 0 },
		"two kinds": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) {
			f.KnownIDs = append(f.KnownIDs, pkg.KnownID{ID: pkg.UUID(fileID), Kind: pkg.KnownFolder})
		},
		"unknown kind": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) { f.KnownIDs[0].Kind = "note" },
		"parent kind clash": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) {
			f.KnownIDs = []pkg.KnownID{{ID: pkg.UUID(fileID), Kind: pkg.KnownSignature}}
		},
		"omits parent entry": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) {
			f.KnownIDs = slices.DeleteFunc(f.KnownIDs, func(k pkg.KnownID) bool { return k.ID == pkg.UUID(fileID) })
		},
		"omits parent Version": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) {
			f.KnownIDs = slices.DeleteFunc(f.KnownIDs, func(k pkg.KnownID) bool { return pkg.HEAD(k.ID) == f.HEAD })
		},
		"omits Package": func(f *pkg.ParentFacts, _ *pkg.CommitRequest) {
			f.KnownIDs = slices.DeleteFunc(f.KnownIDs, func(k pkg.KnownID) bool { return k.Kind == pkg.KnownPackage })
		},
		"version as entry": func(f *pkg.ParentFacts, r *pkg.CommitRequest) {
			r.Tracking = map[string]pkg.UUID{"hello.txt": pkg.UUID(versionID)}
		},
		"folder as file": func(f *pkg.ParentFacts, r *pkg.CommitRequest) {
			f.KnownIDs = append(f.KnownIDs, pkg.KnownID{ID: memoryID(900), Kind: pkg.KnownFolder})
			r.Tracking = map[string]pkg.UUID{"added.txt": memoryID(900)}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := historyFixture(t)
			s.addFile("added.txt", []byte("fresh\n"))
			facts := hostFacts(t, s)
			r := request(headOf(t, s))
			mutate(&facts, &r)
			before := controlSnapshot(s)
			_, err := pkg.CommitVersion(context.Background(), newCommitHost(s), r, pkg.CommitOptions{Parent: &facts}, pkg.DefaultLimits(), supportAllVocabulary())
			if err == nil || !reflect.DeepEqual(controlSnapshot(s), before) {
				t.Fatalf("inconsistent Host facts accepted or wrote output: %v", err)
			}
			t.Log(err)
		})
	}
}

// A Working view skips hashing of Host-asserted unchanged files and reports
// them, while staged and reused objects are still verified.
func TestWorkingViewHashesOnlyChangedEntries(t *testing.T) {
	s := historyFixture(t)
	s.addFile("added.txt", []byte("fresh\n"))
	facts := hostFacts(t, s)
	hello := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes([]byte("hello\n")), Size: 6}
	s.opens = nil
	out, err := pkg.CommitVersion(context.Background(), newCommitHost(s), request(headOf(t, s)), pkg.CommitOptions{Parent: &facts, Working: &pkg.WorkingView{Unchanged: map[string]pkg.ContentObjectRef{"hello.txt": hello}}}, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.UncheckedWorking, []string{"hello.txt"}) || len(out.Content.Reused) != 1 || out.Content.Reused[0] != hello {
		t.Fatalf("unchecked %v content %+v", out.UncheckedWorking, out.Content)
	}
	for _, p := range s.opens {
		if p == "hello.txt" {
			t.Fatal("unchanged Working file was hashed")
		}
	}

	// A stale fact naming a new ContentID cannot admit wrong bytes.
	s = historyFixture(t)
	s.addFile("added.txt", []byte("fresh\n"))
	facts = hostFacts(t, s)
	before := controlSnapshot(s)
	stale := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes([]byte("stale\n")), Size: 6}
	_, err = pkg.CommitVersion(context.Background(), newCommitHost(s), request(headOf(t, s)), pkg.CommitOptions{Parent: &facts, Working: &pkg.WorkingView{Unchanged: map[string]pkg.ContentObjectRef{"added.txt": stale}}}, pkg.DefaultLimits(), supportAllVocabulary())
	var p *pkg.ProtocolError
	if !errors.As(err, &p) || p.Code != pkg.ReasonObjectHashMismatch || !reflect.DeepEqual(controlSnapshot(s), before) {
		t.Fatalf("stale Working fact: %v", err)
	}
	// A fact for an absent path is rejected.
	_, err = pkg.CommitVersion(context.Background(), newCommitHost(s), request(headOf(t, s)), pkg.CommitOptions{Working: &pkg.WorkingView{Unchanged: map[string]pkg.ContentObjectRef{"absent.txt": hello}}}, pkg.DefaultLimits(), supportAllVocabulary())
	if err == nil {
		t.Fatal("Working fact for an absent path accepted")
	}
}

func TestVerificationReportsExplicitScope(t *testing.T) {
	s := treeFixture(t, "complete-history")
	full, err := scopedVerify(t, s, nil)
	if err != nil || full.Scope.Kind != pkg.ScopeComplete || !full.Scope.IsComplete() || full.Scope.Versions != nil {
		t.Fatalf("full scope %+v %v", full.Scope, err)
	}
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	head := h.Versions[len(h.Versions)-1].Version.VersionID
	scoped, err := scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{head}})
	if err != nil || scoped.Scope.Kind != pkg.ScopeVersionScoped || scoped.Scope.IsComplete() || !reflect.DeepEqual(scoped.Scope.Versions, []pkg.VersionID{head}) {
		t.Fatalf("scoped scope %+v %v", scoped.Scope, err)
	}
}

func TestContentSetDigest(t *testing.T) {
	a := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes([]byte("a")), Size: 1}
	b := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes([]byte("bb")), Size: 2}
	n, empty, err := pkg.ContentSetDigest(nil)
	if err != nil || n != 0 || empty != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(n, empty, err)
	}
	first, second := a, b
	if first.ContentID > second.ContentID {
		first, second = second, first
	}
	line := func(r pkg.ContentObjectRef) string {
		return string(r.ContentID) + " " + map[int64]string{1: "1", 2: "2"}[r.Size] + "\n"
	}
	sum := sha256.Sum256([]byte(line(first) + line(second)))
	n, digest, err := pkg.ContentSetDigest([]pkg.ContentObjectRef{b, a, b})
	if err != nil || n != 2 || digest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal(n, digest, err)
	}
	if _, _, err = pkg.ContentSetDigest([]pkg.ContentObjectRef{a, {ContentID: a.ContentID, Size: 2}}); err == nil {
		t.Fatal("one ContentID with two sizes accepted")
	}
}

func TestEncodePortableMemoryMatchesInternalEncoder(t *testing.T) {
	s := treeFixture(t, "complete-history")
	memory, err := pkg.ReadPortableMemory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	note := baseNote()
	note.NoteID = pkg.NoteID(memoryID(777))
	note.Body = "<escaped & kept>"
	memory.Notes.Revisions = append(memory.Notes.Revisions, note)
	internal, err := pkg.EncodeMemoryForTest(context.Background(), memory, pkg.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	public, err := pkg.EncodePortableMemory(context.Background(), memory, pkg.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	again, _ := pkg.EncodePortableMemory(context.Background(), memory, pkg.DefaultLimits())
	if !reflect.DeepEqual(public, internal) || !reflect.DeepEqual(public, again) || len(public) != 5 {
		t.Fatal("public encoder differs from the internal encoder or is not deterministic")
	}
	for _, p := range pkg.PortableMemoryPaths() {
		if _, ok := public[p]; !ok {
			t.Fatal("missing document", p)
		}
	}
	memory.Tags.Revisions = append(memory.Tags.Revisions, pkg.TagRevision{Revision: 99, Tag: " bad", Action: "add", OccurredAt: "x"})
	if _, err = pkg.EncodePortableMemory(context.Background(), memory, pkg.DefaultLimits()); err == nil {
		t.Fatal("schema-invalid memory encoded")
	}
}

// Pins the documented SDK-2 trust boundary: the SDK cannot see identities
// older than the parent, so an incomplete Host KnownIDs set lets a freeze
// succeed and publish a Version that full verification reports INVALID.
// Changing this behaviour must be deliberate (see docs/scoped-freeze.md).
func TestIncompleteKnownIDsAreTheHostsResponsibility(t *testing.T) {
	s, h := sealedFixture(t)
	removed := oldFileID(t, h) // a file entry of V2, absent from the parent V3
	facts := hostFacts(t, s)
	facts.KnownIDs = slices.DeleteFunc(facts.KnownIDs, func(k pkg.KnownID) bool { return k.ID == removed })
	s.entries = append(s.entries, pkg.TreeEntry{Path: "reused-id", Kind: "directory"})
	r := request(headOf(t, s))
	r.Tracking = map[string]pkg.UUID{"reused-id": removed}
	if _, err := pkg.CommitVersion(context.Background(), newCommitHost(s), r, pkg.CommitOptions{Parent: &facts}, pkg.DefaultLimits(), supportAllVocabulary()); err != nil {
		t.Fatal("freeze unexpectedly detected the omission:", err)
	}
	out, err := pkg.Verify(context.Background(), s, pkg.DefaultLimits(), pkg.VerificationOptions{Support: supportAllVocabulary(), ProveCompleteness: true})
	if err == nil || out.Result.Structure != pkg.StructureInvalid {
		t.Fatalf("full verification did not report the kind change: %+v %v", out.Result, err)
	}
	// The complete set rejects the same freeze before anything is staged.
	s, h = sealedFixture(t)
	removed = oldFileID(t, h)
	facts = hostFacts(t, s)
	s.entries = append(s.entries, pkg.TreeEntry{Path: "reused-id", Kind: "directory"})
	before := controlSnapshot(s)
	r = request(headOf(t, s))
	r.Tracking = map[string]pkg.UUID{"reused-id": removed}
	if _, err = pkg.CommitVersion(context.Background(), newCommitHost(s), r, pkg.CommitOptions{Parent: &facts}, pkg.DefaultLimits(), supportAllVocabulary()); err == nil || !reflect.DeepEqual(controlSnapshot(s), before) {
		t.Fatal("complete KnownIDs did not prevent the kind change", err)
	}
}
