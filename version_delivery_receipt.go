// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"github.com/orbifabric/package-go/internal/strict25519"
)

// Single-version delivery receipt (package-spec chapter 12 section 8.1,
// PKG-VDELIV-065/066). The receipt is an evidence-envelope.v1 object outside
// every artifact; it is never embedded in a Package.
const (
	VersionDeliveryReceiptKind          = "version_delivery_receipt"
	VersionDeliveryReceiptSubjectSchema = "orbifabric.package.version-delivery-receipt-subject.v1"
	// DeliveryReceiptPurpose is the TrustRequest.Purpose of receipt issuers:
	// the one delivery receipt key purpose shared by delivery_receipt and
	// version_delivery_receipt (PKG-VDELIV-065, PKG-CONTRACT-015). It is the
	// purpose VerifyEvidence already uses for delivery_receipt, so one Host
	// pin covers both kinds; kind and subject schema inside the signing input
	// keep the two from standing in for each other.
	DeliveryReceiptPurpose = "orbifabric.package.delivery-receipt-subject.v1"
)

// ReceiptState is the receipt result (VALID / INVALID).
type ReceiptState string

// ReceiptMatchState compares a valid receipt with a held artifact.
type ReceiptMatchState string

const (
	ReceiptValid           ReceiptState      = "VALID"
	ReceiptInvalid         ReceiptState      = "INVALID"
	ReceiptMatch           ReceiptMatchState = "MATCH"
	ReceiptMismatch        ReceiptMatchState = "MISMATCH"
	ReceiptMatchNotChecked ReceiptMatchState = "NOT_CHECKED"
)

// VersionDeliveryReceiptFacts are an issuer's facts of one receipt: which
// representation and which artifact bytes a recipient obtained. Take
// RepresentationID/RepresentationDigest/PackageID/VersionID from the Host
// delivery record (or InspectVersionDeliveryZIP) and ArtifactDigest from
// ZIPWriteResult.ArtifactDigest or ArtifactDigestOf. DeliveryRef and
// RecipientRef are opaque Host references (1-128 ASCII letters, digits, '.',
// '_', ':' or '-', starting with a letter or digit), for example UUID strings;
// never e-mail addresses, names, link tokens or access codes.
type VersionDeliveryReceiptFacts struct {
	EvidenceID           EvidenceID
	PackageID            PackageID
	VersionID            VersionID
	RepresentationID     RepresentationID
	RepresentationDigest ContentID
	ArtifactDigest       ContentID
	// Issuer is the issuer's nonempty name; OrbiFabric Cloud uses "OrbiFabric".
	Issuer       string
	DeliveryRef  string
	RecipientRef string
	CreatedAt    time.Time
	ObservedAt   time.Time
	Outcome      string // received | verified | rejected
}

// NewVersionDeliveryReceiptSubject builds and schema-checks one
// version-delivery-receipt-subject.v1. Hash it with EvidenceSubjectDigest and
// encode it with EvidenceSubjectCanonicalJSON, both with kind
// VersionDeliveryReceiptKind.
func NewVersionDeliveryReceiptSubject(ctx context.Context, facts VersionDeliveryReceiptFacts, l Limits) (EvidenceSubject, error) {
	if err := l.Validate(); err != nil {
		return EvidenceSubject{}, err
	}
	created, err := Timestamp(facts.CreatedAt)
	if err != nil {
		return EvidenceSubject{}, err
	}
	observed, err := Timestamp(facts.ObservedAt)
	if err != nil {
		return EvidenceSubject{}, err
	}
	s := EvidenceSubject{Schema: VersionDeliveryReceiptSubjectSchema, EvidenceID: facts.EvidenceID, PackageID: facts.PackageID, VersionID: facts.VersionID, Issuer: facts.Issuer, CreatedAt: created, ObservedAt: observed, Outcome: facts.Outcome,
		RepresentationID: facts.RepresentationID, RepresentationDigest: facts.RepresentationDigest, ArtifactDigest: facts.ArtifactDigest, DeliveryRef: facts.DeliveryRef, RecipientRef: facts.RecipientRef}
	return validatedEvidenceSubject(ctx, s, VersionDeliveryReceiptKind, l)
}

// EvidenceSubjectCanonicalJSON returns J(subject) for kind: the canonical
// bytes that EvidenceSubjectDigest hashes after the ASCII subject schema and
// LF (PKG-CONTRACT-009/015). For version_delivery_receipt they equal
// vectors/version-delivery.v1.json receipt_golden.subject_canonical_hex.
func EvidenceSubjectCanonicalJSON(ctx context.Context, s EvidenceSubject, kind string, l Limits) ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	s, err := validatedEvidenceSubject(ctx, s, kind, l)
	if err != nil {
		return nil, err
	}
	return CanonicalJSON(ctx, subjectValue(s, kind), l)
}

// SignVersionDeliveryReceiptRequest pins the issuer's receipt key.
type SignVersionDeliveryReceiptRequest struct {
	KeyID string
	// PublicKey is the selected Ed25519 receipt key; the Signer's profile
	// key must equal it and the response is verified against it.
	PublicKey []byte
}

// SignVersionDeliveryReceipt issues one version_delivery_receipt envelope:
// it computes subject_digest, the signing input
// "orbifabric.package.evidence-envelope.v1" + LF + J(envelope without
// signature), obtains the signature through the Signer port (only
// Profile().PublicKey and Sign are used; the key must be bound to the
// delivery receipt purpose by the issuer), verifies it with strict Ed25519
// and returns the envelope with its canonical JSON bytes, which are the
// portable receipt. OrbiFabric Cloud issues receipts in PHP under the same
// rules; this is the reference and test issuer. There is no fallback key.
func SignVersionDeliveryReceipt(ctx context.Context, subject EvidenceSubject, signer Signer, request SignVersionDeliveryReceiptRequest, l Limits) (EvidenceEnvelope, []byte, error) {
	fail := func(err error) (EvidenceEnvelope, []byte, error) { return EvidenceEnvelope{}, nil, err }
	if err := l.Validate(); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if signer == nil {
		return fail(schemaError("missing receipt signer"))
	}
	if n := utf8.RuneCountInString(request.KeyID); !utf8.ValidString(request.KeyID) || n < 1 || n > 256 || len(request.PublicKey) != 32 {
		return fail(schemaError("invalid receipt key selection"))
	}
	key := bytes.Clone(request.PublicKey)
	if err := strict25519.CheckPublicKey(ctx, key); err != nil {
		if errors.Is(err, strict25519.ErrInvalid) {
			return fail(protocolError(ReasonBadSignature, "invalid receipt public key"))
		}
		return fail(err)
	}
	subject, err := validatedEvidenceSubject(ctx, subject, VersionDeliveryReceiptKind, l)
	if err != nil {
		return fail(err)
	}
	digest, err := EvidenceSubjectDigest(ctx, subject, VersionDeliveryReceiptKind, l)
	if err != nil {
		return fail(err)
	}
	profile, err := signer.Profile(ctx)
	if err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if !bytes.Equal(profile.PublicKey, key) {
		return fail(protocolError(ReasonBadSignature, "selected receipt signer changed its public key"))
	}
	e := EvidenceEnvelope{Schema: EvidenceEnvelopeSchema, Kind: VersionDeliveryReceiptKind, Subject: subject, SubjectDigest: digest, KeyID: request.KeyID, Algorithm: "ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(key), Fingerprint: ContentIDForBytes(key)}
	input, err := EvidenceSigningInput(ctx, e, l)
	if err != nil {
		return fail(err)
	}
	signature, err := signer.Sign(ctx, bytes.Clone(input))
	if err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if err = VerifyEd25519Strict(ctx, key, input, bytes.Clone(signature), l); err != nil {
		return fail(err)
	}
	e.Signature = base64.RawURLEncoding.EncodeToString(signature)
	if e, err = validatedEvidenceEnvelope(ctx, e, l); err != nil {
		return fail(err)
	}
	b, err := CanonicalJSON(ctx, evidenceValue(e, true), l)
	if err != nil {
		return fail(err)
	}
	return e, b, nil
}

// VersionDeliveryReceiptArtifact is the artifact a receipt is checked
// against. Set exactly one of Archive and Tree.
type VersionDeliveryReceiptArtifact struct {
	// Archive is the raw artifact (a ZIP). The SDK hashes exactly these
	// bytes for receipt_artifact and reads the representation from them.
	Archive ArchiveSource
	// Tree is an unpacked artifact. Its receipt_artifact is NOT_CHECKED
	// unless Digest gives H(raw bytes) of the same artifact.
	Tree   SnapshotSource
	Digest *ContentID
}

// VersionDeliveryReceiptResult holds the PKG-VDELIV-066 results. They are
// receipt results only and never part of the Package verification Result.
type VersionDeliveryReceiptResult struct {
	Receipt               ReceiptState      `json:"receipt"`
	ReceiptRepresentation ReceiptMatchState `json:"receipt_representation"`
	ReceiptArtifact       ReceiptMatchState `json:"receipt_artifact"`
	ReasonCodes           []ReasonCode      `json:"reason_codes"`
}

// VersionDeliveryReceiptVerification is one receipt check.
type VersionDeliveryReceiptVerification struct {
	Result VersionDeliveryReceiptResult
	// Envelope is the parsed receipt when its schema, kind/subject and
	// subject digest checks passed (even if the signature then failed).
	Envelope *EvidenceEnvelope
	// Identity is issuer trust under DeliveryReceiptPurpose: UNKNOWN when
	// the receipt is INVALID, UNTRUSTED for valid mathematics without a
	// matching Host rule, TRUSTED only with one. It is a separate Host
	// decision, not one of the PKG-VDELIV-066 results.
	Identity IdentityState
	// Artifact is the representation identity read from the held artifact;
	// nil when no artifact was given or it held no schema-valid
	// representation.json. ArtifactDigest is the digest that was compared.
	Artifact       *VersionDeliveryIdentity
	ArtifactDigest *ContentID
}

// MatchesArtifact reports a VALID receipt that names both the held
// representation and the held artifact bytes.
func (r VersionDeliveryReceiptResult) MatchesArtifact() bool {
	return r.Receipt == ReceiptValid && r.ReceiptRepresentation == ReceiptMatch && r.ReceiptArtifact == ReceiptMatch
}

// VerifyVersionDeliveryReceipt checks one single-version delivery receipt
// (PKG-VDELIV-066) and, when artifact is given, whether it names that
// artifact. Order: envelope schema, kind version_delivery_receipt with the
// version-delivery-receipt-subject.v1 subject (anything else, including a
// delivery_receipt envelope, is INVALID with INVALID_EVIDENCE) and the
// recomputed subject digest; then key, fingerprint and strict Ed25519 (INVALID
// with BAD_SIGNATURE). An INVALID receipt leaves both comparisons NOT_CHECKED.
// With an artifact: its representation.json (read after PKG-CONTRACT-016/017
// preflight) is hashed into the representation digest and compared with the
// subject together with representation_id, package_id and package_version_id
// (MISMATCH with RECEIPT_REPRESENTATION_MISMATCH, also when the artifact is
// not safely readable or holds no schema-valid representation.json), and the
// raw-byte digest is compared with artifact_digest (MISMATCH with
// RECEIPT_ARTIFACT_MISMATCH; NOT_CHECKED for a Tree without Digest). Without
// an artifact both are NOT_CHECKED: the receipt then proves no file.
//
// A MATCH says only that the receipt names this representation or these
// bytes; whether the artifact is an exact or formal delivery is a separate
// VerifyVersionDelivery. Representation MATCH with artifact MISMATCH is a
// legitimate result (another ZIP writing or a rewritten attachment.json), and
// receipts of several recipients share both digests with different
// recipient_ref. Issuer trust is reported in Identity only.
//
// The digest and the representation of an Archive come from one archive
// observation, stable until both are read. A held artifact refused by resource
// policy is not safely readable: MISMATCH (both results when its raw bytes
// cannot be hashed) with the mismatch reasons and RESOURCE_LIMIT, never MATCH.
// Errors are returned only for cancellation, Host I/O, instability, invalid
// arguments and an envelope beyond resource policy (RESOURCE_LIMIT); results
// of a returned error must not be used.
func VerifyVersionDeliveryReceipt(ctx context.Context, envelope io.Reader, artifact *VersionDeliveryReceiptArtifact, l Limits, trust TrustPolicy) (out VersionDeliveryReceiptVerification, err error) {
	out = VersionDeliveryReceiptVerification{Result: VersionDeliveryReceiptResult{Receipt: ReceiptInvalid, ReceiptRepresentation: ReceiptMatchNotChecked, ReceiptArtifact: ReceiptMatchNotChecked, ReasonCodes: []ReasonCode{}}, Identity: IdentityUnknown}
	if err = l.Validate(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if envelope == nil {
		return out, schemaError("missing receipt envelope")
	}
	if artifact != nil && (artifact.Archive == nil) == (artifact.Tree == nil) {
		return out, schemaError("receipt artifact needs exactly one of Archive and Tree")
	}
	if artifact != nil && artifact.Archive != nil && artifact.Digest != nil {
		return out, schemaError("an Archive artifact is hashed by the SDK; Digest is for a Tree")
	}
	if artifact != nil && artifact.Digest != nil {
		if err = artifact.Digest.Validate(); err != nil {
			return out, err
		}
	}
	e, code, err := readReceiptEnvelope(ctx, envelope, l)
	if err != nil {
		return out, err
	}
	if code != "" {
		if code == ReasonBadSignature {
			out.Envelope = &e
		}
		out.Result.ReasonCodes = []ReasonCode{code}
		return out, nil
	}
	out.Envelope = &e
	out.Result.Receipt = ReceiptValid
	out.Identity = IdentityUntrusted
	if trust != nil {
		key, _ := canonicalBase64(e.PublicKey, 32)
		trusted, trustErr := trust.Trusted(ctx, TrustRequest{Purpose: DeliveryReceiptPurpose, PublicKey: key, Issuer: e.Subject.Issuer, KeyID: e.KeyID})
		if trustErr != nil {
			out.Identity = IdentityUnknown
			return out, trustErr
		}
		if trusted {
			out.Identity = IdentityTrusted
		}
	}
	if artifact != nil {
		if err = compareReceiptArtifact(ctx, e.Subject, *artifact, l, &out); err != nil {
			return out, err
		}
	}
	if len(out.Result.ReasonCodes) == 0 {
		out.Result.ReasonCodes = []ReasonCode{ReasonOK}
	}
	return out, ctx.Err()
}

// readReceiptEnvelope returns the reason of an INVALID receipt
// (INVALID_EVIDENCE or BAD_SIGNATURE), or "" for a valid one. Only
// cancellation and resource policy are errors.
func readReceiptEnvelope(ctx context.Context, r io.Reader, l Limits) (EvidenceEnvelope, ReasonCode, error) {
	classify := func(err error, code ReasonCode) (ReasonCode, error) {
		var p *ProtocolError
		if errors.As(err, &p) && p.Code != ReasonResourceLimit && ctx.Err() == nil {
			return code, nil
		}
		return "", err
	}
	v, err := ReadProtocolJSON(ctx, r, l)
	if err != nil {
		code, err := classify(err, ReasonInvalidEvidence)
		return EvidenceEnvelope{}, code, err
	}
	m, err := closedObject(v, "schema", "kind", "subject", "subject_digest", "key_id", "algorithm", "public_key", "fingerprint", "signature")
	if err == nil && m["kind"] != VersionDeliveryReceiptKind {
		err = protocolError(ReasonInvalidEvidence, "a single-version receipt uses kind version_delivery_receipt")
	}
	var e EvidenceEnvelope
	if err == nil {
		e, err = parseReceiptEnvelopeSchema(ctx, m, l)
	}
	if err != nil {
		code, err := classify(err, ReasonInvalidEvidence)
		return e, code, err
	}
	// Key, fingerprint and signature mathematics: BAD_SIGNATURE.
	key, err := canonicalBase64(e.PublicKey, 32)
	if err == nil && ContentIDForBytes(key) != e.Fingerprint {
		err = protocolError(ReasonBadSignature, "receipt fingerprint disagrees with public key")
	}
	var signature []byte
	if err == nil {
		signature, err = canonicalBase64(e.Signature, 64)
	}
	var input []byte
	if err == nil {
		input, err = EvidenceSigningInput(ctx, e, l)
	}
	if err == nil {
		err = VerifyEd25519Strict(ctx, key, input, signature, l)
	}
	if err != nil {
		code, err := classify(err, ReasonBadSignature)
		return e, code, err
	}
	return e, "", nil
}

// parseReceiptEnvelopeSchema applies the envelope and receipt subject
// schemas and the subject digest; base64 canonical form, fingerprint and
// signature are left to the BAD_SIGNATURE stage.
func parseReceiptEnvelopeSchema(ctx context.Context, m map[string]any, l Limits) (EvidenceEnvelope, error) {
	for _, k := range []string{"schema", "kind", "subject_digest", "key_id", "algorithm", "public_key", "fingerprint", "signature"} {
		if _, ok := m[k].(string); !ok {
			return EvidenceEnvelope{}, schemaError("evidence envelope field must be text")
		}
	}
	e := EvidenceEnvelope{Schema: asString(m["schema"]), Kind: asString(m["kind"]), SubjectDigest: ContentID(asString(m["subject_digest"])), KeyID: asString(m["key_id"]), Algorithm: asString(m["algorithm"]), PublicKey: asString(m["public_key"]), Fingerprint: ContentID(asString(m["fingerprint"])), Signature: asString(m["signature"])}
	if e.Schema != EvidenceEnvelopeSchema || e.Algorithm != "ed25519" {
		return e, schemaError("invalid evidence envelope constants")
	}
	var err error
	if e.Subject, err = parseEvidenceSubject(m["subject"], VersionDeliveryReceiptKind); err != nil {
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
	if !base64URLPattern(e.PublicKey, 43) || !base64URLPattern(e.Signature, 86) {
		return e, schemaError("invalid base64url schema pattern")
	}
	digest, err := EvidenceSubjectDigest(ctx, e.Subject, VersionDeliveryReceiptKind, l)
	if err != nil {
		return e, err
	}
	if digest != e.SubjectDigest {
		return e, protocolError(ReasonInvalidEvidence, "receipt subject digest mismatch")
	}
	return e, nil
}

func base64URLPattern(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// compareReceiptArtifact fills the two artifact comparisons of a VALID receipt.
func compareReceiptArtifact(ctx context.Context, s EvidenceSubject, artifact VersionDeliveryReceiptArtifact, l Limits, out *VersionDeliveryReceiptVerification) (err error) {
	tree, digest := artifact.Tree, artifact.Digest
	// unreadable is a protocol failure of the held raw bytes themselves.
	var unreadable error
	if artifact.Archive != nil {
		// One observation serves both the raw-byte digest and the
		// representation, so both results describe the same bytes.
		var archive ArchiveSnapshot
		archive, err = artifact.Archive.BeginArchive(ctx)
		if err != nil {
			if archive != nil {
				err = errors.Join(err, archive.Close())
			}
			return err
		}
		if archive == nil {
			return schemaError("missing artifact archive observation")
		}
		defer func() {
			if err == nil {
				err = archive.CheckStable(ctx)
			}
			err = errors.Join(err, archive.Close())
		}()
		computed, digestErr := snapshotDigest(ctx, archive, l)
		switch {
		case digestErr == nil:
			digest = &computed
		case artifactUnreadable(ctx, digestErr):
			unreadable = digestErr
		default:
			return digestErr
		}
		if tree, err = NewZIPSource(heldArchive{archive}, l); err != nil {
			return err
		}
	}
	out.Result.ReceiptRepresentation = ReceiptMismatch
	readErr := unreadable
	if readErr == nil {
		var identity VersionDeliveryIdentity
		identity, readErr = inspectDeliveryIdentity(ctx, tree, l, false)
		switch {
		case readErr == nil:
			out.Artifact = &identity
			if identity.RepresentationDigest == s.RepresentationDigest && identity.RepresentationID == s.RepresentationID && identity.PackageID == s.PackageID && identity.VersionID == s.VersionID {
				out.Result.ReceiptRepresentation = ReceiptMatch
			}
		case !artifactUnreadable(ctx, readErr):
			out.Result.ReceiptRepresentation = ReceiptMatchNotChecked
			return readErr
		}
	}
	if out.Result.ReceiptRepresentation == ReceiptMismatch {
		out.Result.ReasonCodes = append(out.Result.ReasonCodes, ReasonReceiptRepresentationMismatch)
	}
	switch {
	case digest != nil:
		out.ArtifactDigest = digest
		out.Result.ReceiptArtifact = ReceiptMatch
		if *digest != s.ArtifactDigest {
			out.Result.ReceiptArtifact = ReceiptMismatch
			out.Result.ReasonCodes = append(out.Result.ReasonCodes, ReasonReceiptArtifactMismatch)
		}
	case unreadable != nil:
		// Raw bytes were held but could not be hashed within policy.
		out.Result.ReceiptArtifact = ReceiptMismatch
		out.Result.ReasonCodes = append(out.Result.ReasonCodes, ReasonReceiptArtifactMismatch)
	}
	var p *ProtocolError
	if errors.As(readErr, &p) && p.Code == ReasonResourceLimit {
		// The artifact was refused by resource policy, not shown to differ.
		out.Result.ReasonCodes = append(out.Result.ReasonCodes, ReasonResourceLimit)
	}
	return nil
}

// artifactUnreadable reports a held artifact that cannot be read safely
// (PKG-CONTRACT-016/017, including resource policy): a protocol failure of
// its bytes, not cancellation, Host I/O or instability.
func artifactUnreadable(ctx context.Context, err error) bool {
	var p *ProtocolError
	return ctx.Err() == nil && errors.As(err, &p)
}
