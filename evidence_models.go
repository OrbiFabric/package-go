// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

const EvidenceEnvelopeSchema = "orbifabric.package.evidence-envelope.v1"

// EvidenceSubject is the closed discriminated union of the five subject
// schemas, selected by the envelope kind. Only delivery_receipt has Delivery
// facts, only lifecycle_witness has Event facts, and only
// version_delivery_receipt has the representation/artifact/ref facts and no
// VersionSubjectDigest (PKG-VDELIV-065). Outcome belongs to both receipt
// kinds. Empty unused fields are omitted; inappropriate nonempty variant
// fields reject.
type EvidenceSubject struct {
	Schema               string
	EvidenceID           EvidenceID
	PackageID            PackageID
	VersionID            VersionID
	VersionSubjectDigest ContentID
	Issuer               string
	CreatedAt            string
	ObservedAt           string
	DeliveryID           DeliveryID
	DeliveryDigest       ContentID
	Outcome              string
	EventID              EventID
	EventDigest          ContentID
	// Single-version delivery receipt facts (kind version_delivery_receipt):
	// the receipted representation, the digest of the artifact bytes the
	// recipient obtained, and opaque Host references of the delivery record
	// and recipient record (never e-mail, names, link tokens or access codes).
	RepresentationID     RepresentationID
	RepresentationDigest ContentID
	ArtifactDigest       ContentID
	DeliveryRef          string
	RecipientRef         string
}

func EvidenceSubjectSchema(kind string) (string, error) {
	if !containsText(evidenceKinds, kind) {
		return "", schemaError("unknown evidence kind")
	}
	return "orbifabric.package." + strings.ReplaceAll(kind, "_", "-") + "-subject.v1", nil
}

func evidenceSubjectFields(kind string) []string {
	if kind == VersionDeliveryReceiptKind {
		return []string{"schema", "evidence_id", "package_id", "package_version_id", "representation_id", "representation_digest", "artifact_digest", "issuer", "delivery_ref", "recipient_ref", "created_at", "observed_at", "outcome"}
	}
	fields := []string{"schema", "evidence_id", "package_id", "package_version_id", "version_subject_digest", "issuer", "created_at", "observed_at"}
	if kind == "delivery_receipt" {
		fields = append(fields, "delivery_id", "delivery_digest", "outcome")
	}
	if kind == "lifecycle_witness" {
		fields = append(fields, "event_id", "event_digest")
	}
	return fields
}

func subjectValue(s EvidenceSubject, kind string) map[string]any {
	all := map[string]any{"schema": s.Schema, "evidence_id": string(s.EvidenceID), "package_id": string(s.PackageID), "package_version_id": string(s.VersionID), "version_subject_digest": string(s.VersionSubjectDigest), "issuer": s.Issuer, "created_at": s.CreatedAt, "observed_at": s.ObservedAt,
		"delivery_id": string(s.DeliveryID), "delivery_digest": string(s.DeliveryDigest), "outcome": s.Outcome, "event_id": string(s.EventID), "event_digest": string(s.EventDigest),
		"representation_id": string(s.RepresentationID), "representation_digest": string(s.RepresentationDigest), "artifact_digest": string(s.ArtifactDigest), "delivery_ref": s.DeliveryRef, "recipient_ref": s.RecipientRef}
	m := map[string]any{}
	for _, k := range evidenceSubjectFields(kind) {
		m[k] = all[k]
	}
	return m
}

// validHostRef is ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ (PKG-VDELIV-065).
func validHostRef(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i, r := range s {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

func parseEvidenceSubject(v any, kind string) (EvidenceSubject, error) {
	schema, err := EvidenceSubjectSchema(kind)
	if err != nil {
		return EvidenceSubject{}, err
	}
	fields := evidenceSubjectFields(kind)
	m, err := closedObject(v, fields...)
	if err != nil {
		return EvidenceSubject{}, err
	}
	for _, k := range fields {
		if _, ok := m[k].(string); !ok {
			return EvidenceSubject{}, schemaError("evidence subject field must be text")
		}
	}
	s := EvidenceSubject{Schema: asString(m["schema"]), EvidenceID: EvidenceID(asString(m["evidence_id"])), PackageID: PackageID(asString(m["package_id"])), VersionID: VersionID(asString(m["package_version_id"])), Issuer: asString(m["issuer"]), CreatedAt: asString(m["created_at"]), ObservedAt: asString(m["observed_at"])}
	if s.Schema != schema || s.Issuer == "" {
		return s, schemaError("invalid evidence subject schema/issuer")
	}
	for _, id := range []UUID{UUID(s.EvidenceID), UUID(s.PackageID), UUID(s.VersionID)} {
		if err = id.Validate(); err != nil {
			return s, err
		}
	}
	for _, at := range []string{s.CreatedAt, s.ObservedAt} {
		if _, err = ParseTimestamp(at); err != nil {
			return s, err
		}
	}
	if kind == VersionDeliveryReceiptKind {
		s.RepresentationID = RepresentationID(asString(m["representation_id"]))
		s.RepresentationDigest = ContentID(asString(m["representation_digest"]))
		s.ArtifactDigest = ContentID(asString(m["artifact_digest"]))
		s.DeliveryRef, s.RecipientRef = asString(m["delivery_ref"]), asString(m["recipient_ref"])
		if err = UUID(s.RepresentationID).Validate(); err != nil {
			return s, err
		}
		for _, id := range []ContentID{s.RepresentationDigest, s.ArtifactDigest} {
			if err = id.Validate(); err != nil {
				return s, err
			}
		}
		if !validHostRef(s.DeliveryRef) || !validHostRef(s.RecipientRef) {
			return s, schemaError("invalid receipt delivery_ref/recipient_ref")
		}
	} else {
		s.VersionSubjectDigest = ContentID(asString(m["version_subject_digest"]))
		if err = s.VersionSubjectDigest.Validate(); err != nil {
			return s, err
		}
	}
	if kind == "delivery_receipt" {
		s.DeliveryID = DeliveryID(asString(m["delivery_id"]))
		s.DeliveryDigest = ContentID(asString(m["delivery_digest"]))
		if err = UUID(s.DeliveryID).Validate(); err != nil {
			return s, err
		}
		if err = s.DeliveryDigest.Validate(); err != nil {
			return s, err
		}
	}
	if kind == "delivery_receipt" || kind == VersionDeliveryReceiptKind {
		s.Outcome = asString(m["outcome"])
		if !containsText([]string{"received", "verified", "rejected"}, s.Outcome) {
			return s, schemaError("invalid receipt outcome")
		}
	}
	if kind == "lifecycle_witness" {
		s.EventID = EventID(asString(m["event_id"]))
		s.EventDigest = ContentID(asString(m["event_digest"]))
		if err = UUID(s.EventID).Validate(); err != nil {
			return s, err
		}
		if err = s.EventDigest.Validate(); err != nil {
			return s, err
		}
	}
	return s, nil
}
func validatedEvidenceSubject(ctx context.Context, s EvidenceSubject, kind string, l Limits) (EvidenceSubject, error) {
	if kind != "delivery_receipt" && (s.DeliveryID != "" || s.DeliveryDigest != "") {
		return EvidenceSubject{}, schemaError("non-receipt carries Delivery facts")
	}
	if kind != "delivery_receipt" && kind != VersionDeliveryReceiptKind && s.Outcome != "" {
		return EvidenceSubject{}, schemaError("non-receipt carries an outcome")
	}
	if kind != "lifecycle_witness" && (s.EventID != "" || s.EventDigest != "") {
		return EvidenceSubject{}, schemaError("non-lifecycle carries Event facts")
	}
	if kind != VersionDeliveryReceiptKind && (s.RepresentationID != "" || s.RepresentationDigest != "" || s.ArtifactDigest != "" || s.DeliveryRef != "" || s.RecipientRef != "") {
		return EvidenceSubject{}, schemaError("non-single-version receipt carries representation facts")
	}
	if kind == VersionDeliveryReceiptKind && s.VersionSubjectDigest != "" {
		return EvidenceSubject{}, schemaError("single-version receipt carries a VersionSubject digest")
	}
	v := subjectValue(s, kind)
	if err := validateOptionalValue(ctx, v, l, 0); err != nil {
		return EvidenceSubject{}, err
	}
	return parseEvidenceSubject(v, kind)
}
func EvidenceSubjectDigest(ctx context.Context, s EvidenceSubject, kind string, l Limits) (ContentID, error) {
	if err := l.Validate(); err != nil {
		return "", err
	}
	s, err := validatedEvidenceSubject(ctx, s, kind, l)
	if err != nil {
		return "", err
	}
	b, err := CanonicalJSON(ctx, subjectValue(s, kind), l)
	if err != nil {
		return "", err
	}
	return domainDigest(s.Schema, b), nil
}

type EvidenceEnvelope struct {
	Schema        string
	Kind          string
	Subject       EvidenceSubject
	SubjectDigest ContentID
	KeyID         string
	Algorithm     string
	PublicKey     string
	Fingerprint   ContentID
	Signature     string
}

func evidenceValue(e EvidenceEnvelope, signature bool) map[string]any {
	m := map[string]any{"schema": e.Schema, "kind": e.Kind, "subject": subjectValue(e.Subject, e.Kind), "subject_digest": string(e.SubjectDigest), "key_id": e.KeyID, "algorithm": e.Algorithm, "public_key": e.PublicKey, "fingerprint": string(e.Fingerprint)}
	if signature {
		m["signature"] = e.Signature
	}
	return m
}
func parseEvidenceEnvelope(v any) (EvidenceEnvelope, error) {
	m, err := closedObject(v, "schema", "kind", "subject", "subject_digest", "key_id", "algorithm", "public_key", "fingerprint", "signature")
	if err != nil {
		return EvidenceEnvelope{}, err
	}
	for _, k := range []string{"schema", "kind", "subject_digest", "key_id", "algorithm", "public_key", "fingerprint", "signature"} {
		if _, ok := m[k].(string); !ok {
			return EvidenceEnvelope{}, schemaError("evidence envelope field must be text")
		}
	}
	e := EvidenceEnvelope{Schema: asString(m["schema"]), Kind: asString(m["kind"]), SubjectDigest: ContentID(asString(m["subject_digest"])), KeyID: asString(m["key_id"]), Algorithm: asString(m["algorithm"]), PublicKey: asString(m["public_key"]), Fingerprint: ContentID(asString(m["fingerprint"])), Signature: asString(m["signature"])}
	if e.Schema != EvidenceEnvelopeSchema || e.Algorithm != "ed25519" {
		return e, schemaError("invalid evidence envelope constants")
	}
	e.Subject, err = parseEvidenceSubject(m["subject"], e.Kind)
	if err != nil {
		return e, err
	}
	if n := utf8.RuneCountInString(e.KeyID); n < 1 || n > 256 {
		return e, schemaError("invalid evidence key label")
	}
	for _, id := range []ContentID{e.SubjectDigest, e.Fingerprint} {
		if err = id.Validate(); err != nil {
			return e, err
		}
	}
	key, err := canonicalBase64(e.PublicKey, 32)
	if err != nil {
		return e, err
	}
	if _, err = canonicalBase64(e.Signature, 64); err != nil {
		return e, err
	}
	if ContentIDForBytes(key) != e.Fingerprint {
		return e, protocolError(ReasonInvalidEvidence, "evidence fingerprint disagrees")
	}
	return e, nil
}
func ReadEvidenceEnvelope(ctx context.Context, r io.Reader, l Limits) (EvidenceEnvelope, error) {
	v, err := ReadProtocolJSON(ctx, r, l)
	if err != nil {
		return EvidenceEnvelope{}, err
	}
	return parseEvidenceEnvelope(v)
}
func validatedEvidenceEnvelope(ctx context.Context, e EvidenceEnvelope, l Limits) (EvidenceEnvelope, error) {
	if err := l.Validate(); err != nil {
		return EvidenceEnvelope{}, err
	}
	if _, err := validatedEvidenceSubject(ctx, e.Subject, e.Kind, l); err != nil {
		return EvidenceEnvelope{}, err
	}
	v := evidenceValue(e, true)
	if err := validateOptionalValue(ctx, v, l, 0); err != nil {
		return EvidenceEnvelope{}, err
	}
	return parseEvidenceEnvelope(v)
}
func EvidenceSigningInput(ctx context.Context, e EvidenceEnvelope, l Limits) ([]byte, error) {
	if e.Signature == "" {
		e.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	}
	e, err := validatedEvidenceEnvelope(ctx, e, l)
	if err != nil {
		return nil, err
	}
	b, err := CanonicalJSON(ctx, evidenceValue(e, false), l)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(EvidenceEnvelopeSchema), '\n'), b...), nil
}

// ValidateEvidenceUnchanged rejects rewriting any historical envelope/subject
// facts. A fresh issuer observation gets a new EvidenceID; online status is not
// an edit to old portable facts. Append inventories use their separate API.
func ValidateEvidenceUnchanged(ctx context.Context, prior, next EvidenceEnvelope, l Limits) error {
	prior, err := validatedEvidenceEnvelope(ctx, prior, l)
	if err != nil {
		return err
	}
	next, err = validatedEvidenceEnvelope(ctx, next, l)
	if err != nil {
		return err
	}
	a, err := CanonicalJSON(ctx, evidenceValue(prior, true), l)
	if err != nil {
		return err
	}
	b, err := CanonicalJSON(ctx, evidenceValue(next, true), l)
	if err != nil {
		return err
	}
	if string(a) != string(b) {
		return protocolError(ReasonInvalidEvidence, "historical evidence facts rewritten")
	}
	return nil
}

func (s EvidenceSubject) MarshalJSON() ([]byte, error) {
	for _, kind := range evidenceKinds {
		schema, _ := EvidenceSubjectSchema(kind)
		if schema == s.Schema {
			return json.Marshal(subjectValue(s, kind))
		}
	}
	return nil, schemaError("unknown evidence subject schema")
}
func (e EvidenceEnvelope) MarshalJSON() ([]byte, error) { return json.Marshal(evidenceValue(e, true)) }
