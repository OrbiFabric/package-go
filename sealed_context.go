// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/orbifabric/package-go/internal/unicode16"
)

// SealedContextKey is the sealed_metadata.extensions key of a Version's
// frozen context (package-spec PKG-VDELIV-050..052, sealed-context.v1).
const (
	SealedContextKey      = "orbifabric.package.sealed-context"
	SealedContextSchemaV1 = "orbifabric.package.sealed-context.v1"
)

// Target and reference scopes. An internal target resolves inside the sealed
// Version; an external one must not, and Readers make no claim about it.
const (
	SealedScopeInternal = "internal"
	SealedScopeExternal = "external"
)

// SealedContextState is the per-Version sealed_context observation.
type SealedContextState string

const (
	SealedContextAbsent     SealedContextState = "ABSENT"
	SealedContextValid      SealedContextState = "VALID"
	SealedContextInvalid    SealedContextState = "INVALID"
	SealedContextNotChecked SealedContextState = "NOT_CHECKED" // unknown (future) schema, preserved as is
)

// SealedContext is the typed sealed-context.v1 value. Notes are the current
// non-deleted portable notes at freeze time; Tags the current tag set;
// References the source/derivation references the Version needs.
type SealedContext struct {
	Notes      []SealedNote
	Tags       []string
	References []SealedReference
}
type SealedNote struct {
	NoteID NoteID
	Target SealedTarget
	Body   string
}

// SealedTarget.Kind is package, file, folder or version.
type SealedTarget struct {
	Kind  string
	ID    UUID
	Scope string
}

// SealedReference.Kind is copied_from, derived_from, reuses or supersedes.
type SealedReference struct {
	Kind             string
	PackageID        PackageID
	PackageVersionID *VersionID
	Scope            string
}

// Sorted returns a copy in the order sealed-context.v1 requires: notes by
// note_id, tags by UTF-8 bytes, references by the bytes of their canonical
// JSON. It does not deduplicate, normalize or rescope anything.
func (c SealedContext) Sorted() SealedContext {
	out := SealedContext{Notes: slices.Clone(c.Notes), Tags: slices.Clone(c.Tags), References: slices.Clone(c.References)}
	slices.SortStableFunc(out.Notes, func(a, b SealedNote) int { return strings.Compare(string(a.NoteID), string(b.NoteID)) })
	slices.Sort(out.Tags)
	slices.SortStableFunc(out.References, func(a, b SealedReference) int {
		return strings.Compare(string(referenceKey(a)), string(referenceKey(b)))
	})
	return out
}

// Value returns the JSON value stored under SealedContextKey.
func (c SealedContext) Value() map[string]any {
	notes := make([]any, 0, len(c.Notes))
	for _, n := range c.Notes {
		notes = append(notes, map[string]any{"note_id": string(n.NoteID), "target": map[string]any{"kind": n.Target.Kind, "id": string(n.Target.ID), "scope": n.Target.Scope}, "body": n.Body})
	}
	tags := make([]any, 0, len(c.Tags))
	for _, t := range c.Tags {
		tags = append(tags, t)
	}
	refs := make([]any, 0, len(c.References))
	for _, r := range c.References {
		refs = append(refs, referenceValue(r))
	}
	return map[string]any{"schema": SealedContextSchemaV1, "notes": notes, "tags": tags, "references": refs}
}

func referenceValue(r SealedReference) map[string]any {
	v := map[string]any{"kind": r.Kind, "package_id": string(r.PackageID), "scope": r.Scope}
	if r.PackageVersionID != nil {
		v["package_version_id"] = string(*r.PackageVersionID)
	}
	return v
}

// referenceKey is J(item) of orbifabric.canonical-json.v1 for the closed,
// all-ASCII-key reference object; values are validated before comparison.
func referenceKey(r SealedReference) []byte {
	b, err := CanonicalJSON(context.Background(), referenceValue(r), DefaultLimits())
	if err != nil {
		return nil
	}
	return b
}

// SetSealedContext validates c against the sealed-context.v1 schema and its
// ordering/uniqueness rules, then stores it under SealedContextKey. Relational
// rules that need the new Version (internal target resolution and reference
// scope) are checked by Commit/CommitVersion before anything is staged.
func (s *SealedMetadata) SetSealedContext(c SealedContext) error {
	value := c.Value()
	if _, err := parseSealedContext(value); err != nil {
		return err
	}
	if s.Extensions == nil {
		s.Extensions = map[string]any{}
	}
	s.Extensions[SealedContextKey] = value
	return nil
}

// ReadSealedContext reports a Version's sealed context. ABSENT and NOT_CHECKED
// return a nil context and no error; a NOT_CHECKED value (unknown schema) is
// left byte-for-byte in the Version. INVALID returns an INVALID_METADATA error
// and the value must not be displayed as frozen context. VALID requires the
// v1 schema and PKG-VDELIV-051 against the Version's own manifest.
func ReadSealedContext(ctx context.Context, v Version, m Manifest, l Limits) (*SealedContext, SealedContextState, error) {
	if err := ctx.Err(); err != nil {
		return nil, SealedContextInvalid, err
	}
	raw, present := v.SealedMetadata.Extensions[SealedContextKey]
	if !present {
		return nil, SealedContextAbsent, nil
	}
	object, isObject := raw.(map[string]any)
	if !isObject || object["schema"] != SealedContextSchemaV1 {
		return nil, SealedContextNotChecked, nil
	}
	if err := validateOptionalValue(ctx, raw, l, 0); err != nil {
		return nil, SealedContextInvalid, protocolError(ReasonInvalidMetadata, "sealed context exceeds value policy")
	}
	c, err := parseSealedContext(object)
	if err == nil {
		err = checkSealedContextScopes(ctx, c, v, m, l)
	}
	if err != nil {
		return nil, SealedContextInvalid, err
	}
	return &c, SealedContextValid, nil
}

// validateWrittenSealedContext rejects a v1 value a Writer is about to seal
// that would not read back VALID. Unknown schemas are preserved as given.
func validateWrittenSealedContext(ctx context.Context, v Version, m Manifest, l Limits) error {
	_, state, err := ReadSealedContext(ctx, v, m, l)
	if state == SealedContextInvalid {
		return err
	}
	return nil
}

func sealedError(detail string) error {
	return protocolError(ReasonInvalidMetadata, "sealed context: "+detail)
}

func sealedObject(v any, required []string, optional ...string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, sealedError("expected object")
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, sealedError("missing " + k)
		}
	}
	for k := range m {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return nil, sealedError("unknown property " + k)
		}
	}
	return m, nil
}
func sealedText(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && utf8.ValidString(s)
}
func sealedUUID(v any) (UUID, error) {
	s, ok := v.(string)
	if !ok || UUID(s).Validate() != nil {
		return "", sealedError("invalid UUIDv7")
	}
	return UUID(s), nil
}
func sealedArray(v any) ([]any, error) {
	switch a := v.(type) {
	case []any:
		return a, nil
	default:
		return nil, sealedError("expected array")
	}
}

// parseSealedContext checks the closed v1 schema plus order and uniqueness.
func parseSealedContext(v any) (SealedContext, error) {
	m, err := sealedObject(v, []string{"schema", "notes", "tags", "references"})
	if err != nil {
		return SealedContext{}, err
	}
	if m["schema"] != SealedContextSchemaV1 {
		return SealedContext{}, sealedError("unknown schema")
	}
	out := SealedContext{Notes: []SealedNote{}, Tags: []string{}, References: []SealedReference{}}
	notes, err := sealedArray(m["notes"])
	if err != nil {
		return SealedContext{}, err
	}
	for i, item := range notes {
		n, err := sealedObject(item, []string{"note_id", "target", "body"})
		if err != nil {
			return SealedContext{}, err
		}
		id, err := sealedUUID(n["note_id"])
		if err != nil {
			return SealedContext{}, err
		}
		body, ok := sealedText(n["body"])
		if !ok {
			return SealedContext{}, sealedError("note body is not text")
		}
		t, err := sealedObject(n["target"], []string{"kind", "id", "scope"})
		if err != nil {
			return SealedContext{}, err
		}
		kind, _ := sealedText(t["kind"])
		if !slices.Contains([]string{"package", "file", "folder", "version"}, kind) {
			return SealedContext{}, sealedError("invalid note target kind")
		}
		target, err := sealedUUID(t["id"])
		if err != nil {
			return SealedContext{}, err
		}
		scope, _ := sealedText(t["scope"])
		if scope != SealedScopeInternal && scope != SealedScopeExternal {
			return SealedContext{}, sealedError("invalid note target scope")
		}
		if i > 0 && string(out.Notes[i-1].NoteID) >= string(id) {
			return SealedContext{}, sealedError("notes are not sorted unique by note_id")
		}
		out.Notes = append(out.Notes, SealedNote{NoteID: NoteID(id), Target: SealedTarget{Kind: kind, ID: target, Scope: scope}, Body: body})
	}
	tags, err := sealedArray(m["tags"])
	if err != nil {
		return SealedContext{}, err
	}
	for i, item := range tags {
		tag, ok := sealedText(item)
		if !ok || tag == "" || strings.TrimFunc(tag, sealedSpace) != tag || unicode16.NFC(tag) != tag {
			return SealedContext{}, sealedError("invalid tag")
		}
		if i > 0 && out.Tags[i-1] >= tag {
			return SealedContext{}, sealedError("tags are not sorted unique")
		}
		out.Tags = append(out.Tags, tag)
	}
	refs, err := sealedArray(m["references"])
	if err != nil {
		return SealedContext{}, err
	}
	var prior []byte
	for _, item := range refs {
		r, err := sealedObject(item, []string{"kind", "package_id", "scope"}, "package_version_id")
		if err != nil {
			return SealedContext{}, err
		}
		kind, _ := sealedText(r["kind"])
		if !slices.Contains([]string{"copied_from", "derived_from", "reuses", "supersedes"}, kind) {
			return SealedContext{}, sealedError("invalid reference kind")
		}
		packageID, err := sealedUUID(r["package_id"])
		if err != nil {
			return SealedContext{}, err
		}
		ref := SealedReference{Kind: kind, PackageID: PackageID(packageID)}
		if raw, ok := r["package_version_id"]; ok {
			id, err := sealedUUID(raw)
			if err != nil {
				return SealedContext{}, err
			}
			version := VersionID(id)
			ref.PackageVersionID = &version
		}
		ref.Scope, _ = sealedText(r["scope"])
		if ref.Scope != SealedScopeInternal && ref.Scope != SealedScopeExternal {
			return SealedContext{}, sealedError("invalid reference scope")
		}
		key := referenceKey(ref)
		if prior != nil && string(prior) >= string(key) {
			return SealedContext{}, sealedError("references are not sorted unique")
		}
		prior = key
		out.References = append(out.References, ref)
	}
	return out, nil
}

// sealedSpace is ECMA-262 \s (WhiteSpace and LineTerminator), the class the
// schema's tag pattern uses. Unlike unicode.IsSpace it excludes U+0085.
func sealedSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x00A0, 0xFEFF, 0x2028, 0x2029:
		return true
	}
	return unicode.Is(unicode.Zs, r)
}

// checkSealedContextScopes applies the PKG-VDELIV-051 resolution rules.
func checkSealedContextScopes(ctx context.Context, c SealedContext, v Version, m Manifest, l Limits) error {
	if err := m.Validate(ctx, l); err != nil {
		return err
	}
	if m.VersionID != v.VersionID || m.PackageID != v.PackageID {
		return schemaError("sealed context Version and manifest disagree")
	}
	entries := map[UUID]string{}
	for _, e := range m.Entries {
		entries[e.ID()] = e.Kind
	}
	for _, n := range c.Notes {
		var resolves bool
		switch n.Target.Kind {
		case "package":
			resolves = n.Target.ID == UUID(v.PackageID)
		case "version":
			resolves = n.Target.ID == UUID(v.VersionID)
		default:
			resolves = entries[n.Target.ID] == n.Target.Kind
		}
		if resolves != (n.Target.Scope == SealedScopeInternal) {
			if resolves {
				return sealedError("external note target resolves within the sealed Version")
			}
			return sealedError("internal note target does not resolve within the sealed Version")
		}
	}
	for _, r := range c.References {
		internal := r.PackageID == v.PackageID && (r.PackageVersionID == nil || *r.PackageVersionID == v.VersionID)
		if internal != (r.Scope == SealedScopeInternal) {
			return sealedError("reference scope disagrees with its target")
		}
	}
	return nil
}
