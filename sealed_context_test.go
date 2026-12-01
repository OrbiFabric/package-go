// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	pkg "github.com/orbifabric/package-go"
)

func sealedFixture(t *testing.T) (*memorySource, pkg.History) {
	t.Helper()
	s := historyFixture(t)
	h, err := pkg.ReadHistory(context.Background(), s, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	return s, h
}

// oldFileID is old.txt, present only in V2 and therefore outside the new Version.
func oldFileID(t *testing.T, h pkg.History) pkg.UUID {
	t.Helper()
	for _, e := range h.Versions[1].Manifest.Entries {
		if e.Name == "old.txt" {
			return e.ID()
		}
	}
	t.Fatal("fixture lacks old.txt")
	return ""
}

func validContext(t *testing.T, h pkg.History) pkg.SealedContext {
	t.Helper()
	packageID := h.Root.Package.PackageID
	first := h.Versions[0].Version.VersionID
	other := pkg.PackageID(memoryID(500))
	return pkg.SealedContext{
		Notes: []pkg.SealedNote{
			{NoteID: pkg.NoteID(memoryID(103)), Target: pkg.SealedTarget{Kind: "version", ID: pkg.UUID(first), Scope: pkg.SealedScopeExternal}, Body: "earlier Version"},
			{NoteID: pkg.NoteID(memoryID(101)), Target: pkg.SealedTarget{Kind: "package", ID: pkg.UUID(packageID), Scope: pkg.SealedScopeInternal}, Body: "package note"},
			{NoteID: pkg.NoteID(memoryID(102)), Target: pkg.SealedTarget{Kind: "file", ID: pkg.UUID(fileID), Scope: pkg.SealedScopeInternal}, Body: "hello note"},
			{NoteID: pkg.NoteID(memoryID(104)), Target: pkg.SealedTarget{Kind: "file", ID: oldFileID(t, h), Scope: pkg.SealedScopeExternal}, Body: "deleted file"},
		},
		Tags: []string{"zeta", "Alpha", "été"},
		References: []pkg.SealedReference{
			{Kind: "supersedes", PackageID: packageID, PackageVersionID: &first, Scope: pkg.SealedScopeExternal},
			{Kind: "derived_from", PackageID: other, Scope: pkg.SealedScopeExternal},
			{Kind: "reuses", PackageID: packageID, Scope: pkg.SealedScopeInternal},
		},
	}
}

func freezeWithContext(t *testing.T, s *memorySource, sealed pkg.SealedMetadata) (pkg.CommitResult, error) {
	t.Helper()
	facts := hostFacts(t, s)
	r := request(headOf(t, s))
	r.SealedMetadata = sealed
	return pkg.CommitVersion(context.Background(), newCommitHost(s), r, pkg.CommitOptions{Parent: &facts}, pkg.DefaultLimits(), supportAllVocabulary())
}

func TestSealedContextRoundTrip(t *testing.T) {
	s, h := sealedFixture(t)
	c := validContext(t, h)
	sealed := pkg.SealedMetadata{Title: "With context"}
	if err := sealed.SetSealedContext(c); err == nil {
		t.Fatal("unsorted sealed context accepted")
	}
	if err := sealed.SetSealedContext(c.Sorted()); err != nil {
		t.Fatal(err)
	}
	out, err := freezeWithContext(t, s, sealed)
	if err != nil {
		t.Fatal(err)
	}
	b := s.data[".packtell/versions/"+string(out.Committed.Version.VersionID)+"/version.json"]
	v, err := pkg.ReadVersion(context.Background(), bytes.NewReader(b), pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	got, state, err := pkg.ReadSealedContext(context.Background(), v, out.Committed.Manifest, pkg.DefaultLimits())
	if err != nil || state != pkg.SealedContextValid || !reflect.DeepEqual(*got, c.Sorted()) {
		t.Fatalf("round trip %v %v\n%+v\n%+v", state, err, got, c.Sorted())
	}
	if !bytes.Contains(b, []byte(`"orbifabric.package.sealed-context":{"notes":[`)) {
		t.Fatalf("sealed context not stored under its namespace: %s", b)
	}
	// The same value checked against a manifest that lacks hello.txt is invalid.
	if _, state, err = pkg.ReadSealedContext(context.Background(), v, pkg.Manifest{Schema: out.Committed.Manifest.Schema, PackageID: v.PackageID, VersionID: v.VersionID, Entries: []pkg.Entry{}}, pkg.DefaultLimits()); state != pkg.SealedContextInvalid || err == nil {
		t.Fatal("unresolved internal file target read as valid", state)
	}
	// A Version without the extension has no sealed context.
	if _, state, err = pkg.ReadSealedContext(context.Background(), h.Versions[0].Version, h.Versions[0].Manifest, pkg.DefaultLimits()); state != pkg.SealedContextAbsent || err != nil {
		t.Fatal("absent context", state, err)
	}
}

func TestSealedContextRejectsInvalidValues(t *testing.T) {
	cases := map[string]func(*pkg.SealedContext, pkg.History){
		"internal unresolved file": func(c *pkg.SealedContext, h pkg.History) { c.Notes[3].Target.Scope = pkg.SealedScopeInternal },
		"external resolves":        func(c *pkg.SealedContext, h pkg.History) { c.Notes[2].Target.Scope = pkg.SealedScopeExternal },
		"internal earlier Version": func(c *pkg.SealedContext, h pkg.History) { c.Notes[0].Target.Scope = pkg.SealedScopeInternal },
		"file kind for folder ID":  func(c *pkg.SealedContext, h pkg.History) { c.Notes[2].Target.Kind = "folder" },
		"reference scope":          func(c *pkg.SealedContext, h pkg.History) { c.References[0].Scope = pkg.SealedScopeInternal },
		"own reference external":   func(c *pkg.SealedContext, h pkg.History) { c.References[2].Scope = pkg.SealedScopeExternal },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, h := sealedFixture(t)
			c := validContext(t, h) // indices refer to validContext's literal order
			mutate(&c, h)
			c = c.Sorted()
			sealed := pkg.SealedMetadata{Title: "Invalid"}
			if err := sealed.SetSealedContext(c); err != nil {
				t.Fatal("schema-valid value refused before commit", err)
			}
			before := controlSnapshot(s)
			_, err := freezeWithContext(t, s, sealed)
			var p *pkg.ProtocolError
			if !errors.As(err, &p) || p.Code != pkg.ReasonInvalidMetadata || !reflect.DeepEqual(controlSnapshot(s), before) {
				t.Fatalf("invalid sealed context sealed: %v", err)
			}
		})
	}
	schema := map[string]func(*pkg.SealedContext){
		"duplicate tag":   func(c *pkg.SealedContext) { c.Tags = []string{"a", "a"} },
		"untrimmed tag":   func(c *pkg.SealedContext) { c.Tags = []string{"a "} },
		"empty tag":       func(c *pkg.SealedContext) { c.Tags = []string{""} },
		"non-NFC tag":     func(c *pkg.SealedContext) { c.Tags = []string{"é"} },
		"duplicate note":  func(c *pkg.SealedContext) { c.Notes = append(c.Notes, c.Notes[0]) },
		"bad target kind": func(c *pkg.SealedContext) { c.Notes[0].Target.Kind = "note" },
		"bad scope":       func(c *pkg.SealedContext) { c.Notes[0].Target.Scope = "" },
		"bad note ID":     func(c *pkg.SealedContext) { c.Notes[0].NoteID = "not-a-uuid" },
		"bad reference":   func(c *pkg.SealedContext) { c.References[0].Kind = "mentions" },
		"duplicate ref":   func(c *pkg.SealedContext) { c.References = append(c.References, c.References[0]) },
		"v4 reference ID": func(c *pkg.SealedContext) {
			c.References[0].PackageID = "6f1b8b8e-3c1d-4d2e-9f3a-2b6c1d7e8f90"
		},
	}
	_, h := sealedFixture(t)
	for name, mutate := range schema {
		t.Run(name, func(t *testing.T) {
			c := validContext(t, h).Sorted()
			mutate(&c)
			c = c.Sorted()
			var sealed pkg.SealedMetadata
			if err := sealed.SetSealedContext(c); err == nil || sealed.Extensions != nil {
				t.Fatal("schema-invalid sealed context stored")
			}
		})
	}
}

// A future schema under the key is preserved as is and is not checked.
func TestSealedContextUnknownSchemaIsPreserved(t *testing.T) {
	s, _ := sealedFixture(t)
	future := map[string]any{"schema": "orbifabric.package.sealed-context.v2", "anything": []any{"kept"}}
	out, err := freezeWithContext(t, s, pkg.SealedMetadata{Title: "Future", Extensions: map[string]any{pkg.SealedContextKey: future}})
	if err != nil {
		t.Fatal(err)
	}
	got, state, err := pkg.ReadSealedContext(context.Background(), out.Committed.Version, out.Committed.Manifest, pkg.DefaultLimits())
	if got != nil || state != pkg.SealedContextNotChecked || err != nil || !reflect.DeepEqual(out.Committed.Version.SealedMetadata.Extensions[pkg.SealedContextKey], future) {
		t.Fatal("future sealed context", state, err)
	}
}

// An unborn Package freezes from Host facts without any parent document.
func TestHostFactsUnbornFreeze(t *testing.T) {
	s := treeFixture(t, "unborn")
	s.addFile("first.txt", []byte("first\n"))
	s.opens = nil
	out, err := pkg.CommitVersion(context.Background(), newCommitHost(s), request(pkg.UnbornHEAD), pkg.CommitOptions{Parent: &pkg.ParentFacts{HEAD: pkg.UnbornHEAD}}, pkg.DefaultLimits(), supportAllVocabulary())
	if err != nil || out.Committed.Version.Ordinal != 1 || out.Committed.Version.ParentVersionID != nil || out.Content.Count != 1 || len(out.Content.Staged) != 1 {
		t.Fatalf("unborn Host-facts freeze %+v %v", out.Content, err)
	}
	for _, p := range s.opens {
		if len(p) > len(".packtell/versions/") && p[:len(".packtell/versions/")] == ".packtell/versions/" {
			t.Fatal("unborn freeze opened a Version document", p)
		}
	}
}

// U+0085 is not in ECMA-262 \s, so the schema's tag pattern accepts it.
func TestSealedContextTagWhitespaceFollowsSchema(t *testing.T) {
	var sealed pkg.SealedMetadata
	if err := sealed.SetSealedContext(pkg.SealedContext{Tags: []string{"a\u0085"}}); err != nil {
		t.Fatal("tag ending in U+0085 refused:", err)
	}
}
