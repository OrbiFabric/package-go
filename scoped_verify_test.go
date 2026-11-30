// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"context"
	"strings"
	"testing"

	pkg "github.com/orbifabric/package-go"
)

func objectsOpened(s *memorySource) map[string]bool {
	out := map[string]bool{}
	for _, p := range s.opens {
		if strings.HasPrefix(p, ".packtell/objects/") {
			out[p] = true
		}
	}
	return out
}

func versionObjects(t *testing.T, h pkg.History, id pkg.VersionID) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, v := range h.Versions {
		if v.Version.VersionID != id {
			continue
		}
		for _, e := range v.Manifest.Entries {
			if e.Kind == "file" {
				p, err := pkg.ContentObjectRef{ContentID: e.ContentID, Size: e.Size}.ObjectPath()
				if err != nil {
					t.Fatal(err)
				}
				out[p] = true
			}
		}
	}
	return out
}

func scopedVerify(t *testing.T, s *memorySource, scope *pkg.CommittedScope) (pkg.Verification, error) {
	t.Helper()
	s.opens = nil
	return pkg.Verify(context.Background(), s, pkg.DefaultLimits(), pkg.VerificationOptions{Support: supportAllVocabulary(), ProveCompleteness: true, Committed: scope})
}

// A scoped verification reads exactly the objects of the selected Versions,
// still checks every Version's documents, and never claims the whole Package.
func TestScopedVerificationReadsOnlySelectedObjects(t *testing.T) {
	s := treeFixture(t, "complete-history")
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil || len(h.Versions) < 2 {
		t.Fatal("fixture needs two Versions", err)
	}
	first, head := h.Versions[0].Version.VersionID, h.Versions[len(h.Versions)-1].Version.VersionID

	full, err := scopedVerify(t, s, nil)
	if err != nil || full.Result.CommittedIntegrity != pkg.IntegrityValid || full.Result.HistoryCompleteness != pkg.HistoryFull || full.Committed != nil {
		t.Fatalf("full verification: %+v %v", full.Result, err)
	}
	if len(objectsOpened(s)) != len(h.Contents) {
		t.Fatalf("full verification read %d of %d objects", len(objectsOpened(s)), len(h.Contents))
	}

	for name, scope := range map[string][]pkg.VersionID{"none": {}, "HEAD": {head}, "first": {first}, "both": {first, head}} {
		t.Run(name, func(t *testing.T) {
			want := map[string]bool{}
			for _, id := range scope {
				for p := range versionObjects(t, h, id) {
					want[p] = true
				}
			}
			out, err := scopedVerify(t, s, &pkg.CommittedScope{Versions: scope})
			if err != nil {
				t.Fatal(err)
			}
			if got := objectsOpened(s); len(got) != len(want) {
				t.Fatalf("read objects %v, want %v", got, want)
			} else {
				for p := range got {
					if !want[p] {
						t.Fatalf("read %s outside the scope", p)
					}
				}
			}
			for _, document := range []string{"/version.json", "/manifest.json"} {
				for _, v := range h.Versions {
					found := false
					for _, p := range s.opens {
						found = found || p == ".packtell/versions/"+string(v.Version.VersionID)+document
					}
					if !found {
						t.Fatalf("scoped verification skipped %s of %s", document, v.Version.VersionID)
					}
				}
			}
			r := out.Result
			if r.Structure != pkg.StructureValid || r.CommittedIntegrity != pkg.IntegrityNotChecked || r.HistoryCompleteness != pkg.HistoryNotChecked {
				t.Fatalf("scoped result claims more than it checked: %+v", r)
			}
			if out.Committed == nil || len(out.Committed.Versions) != len(scope) || out.Content.Integrity != pkg.IntegrityValid || len(out.Content.Verified) != len(want) {
				t.Fatalf("scope or content report: %+v %+v", out.Committed, out.Content)
			}
		})
	}
}

// A damaged object is reported by every verification that reads it, and by
// none that does not.
func TestScopedVerificationReportsDamageInSelectedObjects(t *testing.T) {
	s := treeFixture(t, "complete-history")
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	first, head := h.Versions[0].Version.VersionID, h.Versions[len(h.Versions)-1].Version.VersionID
	inHead := versionObjects(t, h, head)
	damaged := ""
	for p := range versionObjects(t, h, first) {
		if !inHead[p] {
			damaged = p
		}
	}
	if damaged == "" {
		t.Fatal("fixture has no object that only the first Version references")
	}
	b := []byte(string(s.data[damaged]))
	b[0] ^= 1
	s.data[damaged] = b

	full, _ := scopedVerify(t, s, nil)
	if full.Result.CommittedIntegrity != pkg.IntegrityInvalid || full.Result.HistoryCompleteness != pkg.HistoryInvalid {
		t.Fatalf("full verification missed the damage: %+v", full.Result)
	}
	out, err := scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{head}})
	if err != nil || objectsOpened(s)[damaged] || out.Result.CommittedIntegrity != pkg.IntegrityNotChecked || out.Result.HistoryCompleteness != pkg.HistoryNotChecked {
		t.Fatalf("HEAD scope read or judged the first Version's object: %+v %v", out.Result, err)
	}
	out, _ = scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{first}})
	if out.Result.CommittedIntegrity != pkg.IntegrityInvalid || out.Result.HistoryCompleteness != pkg.HistoryInvalid || len(out.Content.Invalid) != 1 {
		t.Fatalf("first-Version scope missed the damage: %+v %+v", out.Result, out.Content)
	}
	delete(s.data, damaged)
	out, _ = scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{first}})
	if out.Result.CommittedIntegrity != pkg.IntegrityUnavailable || len(out.Content.Missing) != 1 {
		t.Fatalf("first-Version scope missed the missing object: %+v %+v", out.Result, out.Content)
	}
}

// Scoping never skips the history itself: a damaged Version document fails a
// scoped verification that reads no objects at all, and a scope naming a
// Version outside the history is refused.
func TestScopedVerificationStillRequiresAValidHistory(t *testing.T) {
	s := treeFixture(t, "complete-history")
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	out, err := scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{"019a0000-0000-7000-8000-0000000000ff"}})
	if err == nil || out.Result.Structure == pkg.StructureValid && out.Result.CommittedIntegrity == pkg.IntegrityValid {
		t.Fatalf("unknown Version in scope was accepted: %+v %v", out.Result, err)
	}
	document := ".packtell/versions/" + string(h.Versions[0].Version.VersionID) + "/version.json"
	b := []byte(string(s.data[document]))
	b[len(b)/2] = '#'
	s.data[document] = b
	out, err = scopedVerify(t, s, &pkg.CommittedScope{})
	if err == nil || out.Result.Structure == pkg.StructureValid {
		t.Fatalf("damaged first Version document passed a scoped verification: %+v %v", out.Result, err)
	}
}

// A freeze names its new Version and excepts the parent: it reads exactly the
// objects the new Version adds, so damage in content it shares with the
// parent is not judged, and damage in what it adds is.
func TestScopedVerificationExceptReadsOnlyTheNewContent(t *testing.T) {
	s := treeFixture(t, "complete-history")
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	first, head := h.Versions[0].Version.VersionID, h.Versions[len(h.Versions)-1].Version.VersionID
	inFirst, inHead := versionObjects(t, h, first), versionObjects(t, h, head)
	added, shared := "", ""
	for p := range inHead {
		if inFirst[p] {
			shared = p
		} else {
			added = p
		}
	}
	if added == "" {
		t.Fatal("fixture HEAD adds no object")
	}
	scope := &pkg.CommittedScope{Versions: []pkg.VersionID{head}, Except: []pkg.VersionID{first}}
	out, err := scopedVerify(t, s, scope)
	if err != nil || out.Result.CommittedIntegrity != pkg.IntegrityNotChecked || len(out.Committed.Except) != 1 {
		t.Fatalf("except scope: %+v %v", out.Result, err)
	}
	for p := range objectsOpened(s) {
		if inFirst[p] {
			t.Fatalf("except scope read %s, which the parent references", p)
		}
	}
	if !objectsOpenedAfter(t, s, scope)[added] {
		t.Fatal("except scope did not read the added object")
	}
	if shared != "" {
		b := []byte(string(s.data[shared]))
		b[0] ^= 1
		s.data[shared] = b
		if out, _ := scopedVerify(t, s, scope); out.Result.CommittedIntegrity != pkg.IntegrityNotChecked {
			t.Fatalf("damage in shared content was judged: %+v", out.Result)
		}
	}
	b := []byte(string(s.data[added]))
	b[0] ^= 1
	s.data[added] = b
	if out, _ := scopedVerify(t, s, scope); out.Result.CommittedIntegrity != pkg.IntegrityInvalid {
		t.Fatalf("damage in added content was not reported: %+v", out.Result)
	}
	if _, err = scopedVerify(t, s, &pkg.CommittedScope{Versions: []pkg.VersionID{head}, Except: []pkg.VersionID{"019a0000-0000-7000-8000-0000000000ff"}}); err == nil {
		t.Fatal("unknown excepted Version accepted")
	}
}

func objectsOpenedAfter(t *testing.T, s *memorySource, scope *pkg.CommittedScope) map[string]bool {
	t.Helper()
	if _, err := scopedVerify(t, s, scope); err != nil {
		t.Fatal(err)
	}
	return objectsOpened(s)
}
