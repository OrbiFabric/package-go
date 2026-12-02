// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"slices"
	"unicode/utf8"
)

// Version Delivery identifiers (package-spec chapter 12, PKG-VDELIV-*).
const (
	ProfileVersionDelivery    = "orbifabric.package.profile.version-delivery.v1"
	CapabilityVersionDelivery = "orbifabric.package.capability.version-delivery.v1"
	VersionDeliveryNamespace  = "orbifabric.package.version-delivery"
	// VersionDeliveryDomain is the descriptor schema and the representation
	// digest domain: H(domain + LF + J(representation)).
	VersionDeliveryDomain = "orbifabric.package.version-delivery.v1"
	// VersionDeliverySignatureDomain is the representation signature schema,
	// its signing-input domain and the TrustRequest.Purpose of its signers.
	VersionDeliverySignatureDomain  = "orbifabric.package.version-delivery-signature.v1"
	VersionDeliveryAttachmentSchema = "orbifabric.package.version-delivery-attachment.v1"
	// VersionDeliverySpecCommit is the package-spec commit implemented here.
	VersionDeliverySpecCommit = "d6210ea230a629d550eab3ab741593c5645463b8"

	deliveryScope   = "single_version"
	deliveryCarrier = "root_payload"
	deliveryDir     = ".packtell/extensions/" + VersionDeliveryNamespace
)

// VersionDeliverySupport is CompleteSupport plus the single-version delivery
// capability and profile. Readers given CompleteSupport (or any support
// without CapabilityVersionDelivery) keep failing closed on a representation
// with UNKNOWN_REQUIRED_CAPABILITY, and report every other input unchanged.
func VersionDeliverySupport() CapabilitySupport {
	s := CompleteSupport()
	s.Capabilities = append(s.Capabilities, CapabilityVersionDelivery)
	s.Profiles = append(s.Profiles, ProfileVersionDelivery)
	return s
}

func supportsDelivery(s CapabilitySupport) bool {
	return containsText(s.Capabilities, CapabilityVersionDelivery)
}

// checkDeliveryDeclaration applies PKG-VDELIV-010/012/013 to the raw format
// object before its generic relationships are checked, so a contradictory
// declaration is reported as INVALID_REPRESENTATION. Values that are not
// well-formed are left to the format schema check.
func checkDeliveryDeclaration(m map[string]any) error {
	texts := func(v any) []string {
		a, _ := v.([]any)
		out := []string{}
		for _, item := range a {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	profiles := texts(m["profiles"])
	required := containsText(texts(m["required_capabilities"]), CapabilityVersionDelivery)
	optional := containsText(texts(m["optional_capabilities"]), CapabilityVersionDelivery)
	declarations, bound := 0, true
	extensions, _ := m["extensions"].([]any)
	for _, item := range extensions {
		e, _ := item.(map[string]any)
		if e["namespace"] != VersionDeliveryNamespace {
			continue
		}
		declarations++
		bound = bound && e["required_capability"] == CapabilityVersionDelivery
	}
	profile := containsText(profiles, ProfileVersionDelivery)
	if !required && !optional && !profile && declarations == 0 {
		return nil
	}
	if !required || optional || !profile || len(profiles) != 1 || declarations != 1 || !bound {
		return protocolError(ReasonInvalidRepresentation, "contradictory single-version declarations")
	}
	return nil
}

// RepresentationID identifies one produced delivery artifact. It is never a
// Package or Version identity.
type RepresentationID UUID

// VersionDeliveryDescriptor is representation.json (version-delivery.v1).
type VersionDeliveryDescriptor struct {
	Schema               string
	RepresentationID     RepresentationID
	Scope                string
	PackageID            PackageID
	VersionID            VersionID
	VersionSubjectDigest ContentID
	ManifestDigest       ContentID
	ContentCommitment    ContentID
	PayloadCarrier       string
	VersionSignatureIDs  []SignatureID
	AttachmentDigest     *ContentID
	CreatedAt            string
}

func (d VersionDeliveryDescriptor) value() map[string]any {
	ids := make([]any, 0, len(d.VersionSignatureIDs))
	for _, id := range d.VersionSignatureIDs {
		ids = append(ids, string(id))
	}
	var attachment any
	if d.AttachmentDigest != nil {
		attachment = string(*d.AttachmentDigest)
	}
	return map[string]any{"schema": d.Schema, "representation_id": string(d.RepresentationID), "scope": d.Scope,
		"package_id": string(d.PackageID), "package_version_id": string(d.VersionID),
		"version_subject_digest": string(d.VersionSubjectDigest), "manifest_digest": string(d.ManifestDigest),
		"content_commitment": string(d.ContentCommitment), "payload_carrier": d.PayloadCarrier,
		"version_signature_ids": ids, "attachment_digest": attachment, "created_at": d.CreatedAt}
}

func parseDeliveryDescriptor(v any) (VersionDeliveryDescriptor, error) {
	m, err := closedObject(v, "schema", "representation_id", "scope", "package_id", "package_version_id", "version_subject_digest", "manifest_digest", "content_commitment", "payload_carrier", "version_signature_ids", "attachment_digest", "created_at")
	if err != nil {
		return VersionDeliveryDescriptor{}, err
	}
	for _, k := range []string{"schema", "representation_id", "scope", "package_id", "package_version_id", "version_subject_digest", "manifest_digest", "content_commitment", "payload_carrier", "created_at"} {
		if _, ok := m[k].(string); !ok {
			return VersionDeliveryDescriptor{}, schemaError("representation field must be text")
		}
	}
	d := VersionDeliveryDescriptor{Schema: asString(m["schema"]), RepresentationID: RepresentationID(asString(m["representation_id"])), Scope: asString(m["scope"]), PackageID: PackageID(asString(m["package_id"])), VersionID: VersionID(asString(m["package_version_id"])), VersionSubjectDigest: ContentID(asString(m["version_subject_digest"])), ManifestDigest: ContentID(asString(m["manifest_digest"])), ContentCommitment: ContentID(asString(m["content_commitment"])), PayloadCarrier: asString(m["payload_carrier"]), CreatedAt: asString(m["created_at"]), VersionSignatureIDs: []SignatureID{}}
	if d.Schema != VersionDeliveryDomain || d.Scope != deliveryScope || d.PayloadCarrier != deliveryCarrier {
		return d, schemaError("invalid representation constants")
	}
	for _, id := range []UUID{UUID(d.RepresentationID), UUID(d.PackageID), UUID(d.VersionID)} {
		if err = id.Validate(); err != nil {
			return d, err
		}
	}
	for _, id := range []ContentID{d.VersionSubjectDigest, d.ManifestDigest, d.ContentCommitment} {
		if err = id.Validate(); err != nil {
			return d, err
		}
	}
	if _, err = ParseTimestamp(d.CreatedAt); err != nil {
		return d, err
	}
	ids, ok := m["version_signature_ids"].([]any)
	if !ok {
		return d, schemaError("version_signature_ids must be an array")
	}
	for _, item := range ids {
		s, ok := item.(string)
		if !ok || UUID(s).Validate() != nil || slices.Contains(d.VersionSignatureIDs, SignatureID(s)) {
			return d, schemaError("invalid version_signature_ids item")
		}
		d.VersionSignatureIDs = append(d.VersionSignatureIDs, SignatureID(s))
	}
	if raw := m["attachment_digest"]; raw != nil {
		s, ok := raw.(string)
		if !ok || ContentID(s).Validate() != nil {
			return d, schemaError("invalid attachment_digest")
		}
		id := ContentID(s)
		d.AttachmentDigest = &id
	}
	return d, nil
}

// RepresentationDigest returns H("orbifabric.package.version-delivery.v1" +
// LF + J(representation)) for a schema-valid descriptor (PKG-VDELIV-032).
func RepresentationDigest(ctx context.Context, d VersionDeliveryDescriptor, l Limits) (ContentID, error) {
	if err := l.Validate(); err != nil {
		return "", err
	}
	if _, err := parseDeliveryDescriptor(d.value()); err != nil {
		return "", err
	}
	b, err := CanonicalJSON(ctx, d.value(), l)
	if err != nil {
		return "", err
	}
	return domainDigest(VersionDeliveryDomain, b), nil
}

// VersionDeliveryAttachment is the optional attachment.json. It is delivery
// material bound only by attachment_digest, never part of the frozen Version.
type VersionDeliveryAttachment struct {
	Schema         string
	AttachmentID   UUID
	CreatedAt      string
	Title          *string
	Message        *string
	RecipientLabel *string
	Purpose        *string
}

func (a VersionDeliveryAttachment) value() map[string]any {
	m := map[string]any{"schema": a.Schema, "attachment_id": string(a.AttachmentID), "created_at": a.CreatedAt}
	for k, v := range map[string]*string{"title": a.Title, "message": a.Message, "recipient_label": a.RecipientLabel, "purpose": a.Purpose} {
		if v != nil {
			m[k] = *v
		}
	}
	return m
}

func parseDeliveryAttachment(v any) (VersionDeliveryAttachment, error) {
	optional := []string{"title", "message", "recipient_label", "purpose"}
	m, err := requiredObject(v, []string{"schema", "attachment_id", "created_at"}, optional...)
	if err != nil {
		return VersionDeliveryAttachment{}, err
	}
	a := VersionDeliveryAttachment{}
	for _, k := range append([]string{"schema", "attachment_id", "created_at"}, optional...) {
		raw, present := m[k]
		if !present {
			continue
		}
		s, ok := raw.(string)
		if !ok || !utf8.ValidString(s) {
			return a, schemaError("attachment field must be text")
		}
		switch k {
		case "schema":
			a.Schema = s
		case "attachment_id":
			a.AttachmentID = UUID(s)
		case "created_at":
			a.CreatedAt = s
		case "title":
			a.Title = &s
		case "message":
			a.Message = &s
		case "recipient_label":
			a.RecipientLabel = &s
		case "purpose":
			a.Purpose = &s
		}
	}
	if a.Schema != VersionDeliveryAttachmentSchema {
		return a, schemaError("invalid attachment schema")
	}
	if err = a.AttachmentID.Validate(); err != nil {
		return a, err
	}
	if _, err = ParseTimestamp(a.CreatedAt); err != nil {
		return a, err
	}
	return a, nil
}

// attachmentDigest is H(J(attachment)) with no domain prefix (PKG-VDELIV-031).
func attachmentDigest(ctx context.Context, a VersionDeliveryAttachment, l Limits) (ContentID, error) {
	b, err := CanonicalJSON(ctx, a.value(), l)
	if err != nil {
		return "", err
	}
	return ContentIDForBytes(b), nil
}

// RepresentationSignature is one envelope under the namespace signatures/
// directory (version-delivery-signature.v1). It signs the representation
// digest only; it is never a VersionSignature and never covers ancestors.
type RepresentationSignature struct {
	Schema               string
	SignatureID          SignatureID
	RepresentationID     RepresentationID
	PackageID            PackageID
	VersionID            VersionID
	RepresentationDigest ContentID
	SignerType           string
	KeyID                string
	Algorithm            string
	PublicKey            string
	Fingerprint          ContentID
	SignedAt             string
	Official             *OfficialSignerFacts
	Signature            string
}

func (e RepresentationSignature) value(includeSignature bool) map[string]any {
	m := map[string]any{"schema": e.Schema, "signature_id": string(e.SignatureID), "representation_id": string(e.RepresentationID), "package_id": string(e.PackageID), "package_version_id": string(e.VersionID), "representation_digest": string(e.RepresentationDigest), "signer_type": e.SignerType, "key_id": e.KeyID, "algorithm": e.Algorithm, "public_key": e.PublicKey, "fingerprint": string(e.Fingerprint), "signed_at": e.SignedAt}
	if includeSignature {
		m["signature"] = e.Signature
	}
	if e.Official != nil {
		m["official"] = map[string]any{"issuer": e.Official.Issuer, "environment": e.Official.Environment, "profile_id": e.Official.ProfileID, "request_id": e.Official.RequestID}
	}
	return m
}

// parseRepresentationSignature mirrors parseVersionSignature: schema failures
// are INVALID_SCHEMA; a fingerprint/key disagreement or a noncanonical
// base64url value is BAD_SIGNATURE.
func parseRepresentationSignature(v any) (RepresentationSignature, error) {
	fields := []string{"schema", "signature_id", "representation_id", "package_id", "package_version_id", "representation_digest", "signer_type", "key_id", "algorithm", "public_key", "fingerprint", "signed_at", "signature"}
	m, err := requiredObject(v, fields, "official")
	if err != nil {
		return RepresentationSignature{}, err
	}
	for _, field := range fields {
		if _, ok := m[field].(string); !ok {
			return RepresentationSignature{}, schemaError("signature field must be text")
		}
	}
	e := RepresentationSignature{Schema: asString(m["schema"]), SignatureID: SignatureID(asString(m["signature_id"])), RepresentationID: RepresentationID(asString(m["representation_id"])), PackageID: PackageID(asString(m["package_id"])), VersionID: VersionID(asString(m["package_version_id"])), RepresentationDigest: ContentID(asString(m["representation_digest"])), SignerType: asString(m["signer_type"]), KeyID: asString(m["key_id"]), Algorithm: asString(m["algorithm"]), PublicKey: asString(m["public_key"]), Fingerprint: ContentID(asString(m["fingerprint"])), SignedAt: asString(m["signed_at"]), Signature: asString(m["signature"])}
	if e.Schema != VersionDeliverySignatureDomain || e.Algorithm != "ed25519" || !containsText([]string{"local_device", "orbifabric_official"}, e.SignerType) {
		return e, schemaError("invalid representation signature constants")
	}
	for _, id := range []UUID{UUID(e.SignatureID), UUID(e.RepresentationID), UUID(e.PackageID), UUID(e.VersionID)} {
		if err = id.Validate(); err != nil {
			return e, err
		}
	}
	for _, id := range []ContentID{e.RepresentationDigest, e.Fingerprint} {
		if err = id.Validate(); err != nil {
			return e, err
		}
	}
	if n := utf8.RuneCountInString(e.KeyID); n < 1 || n > 256 {
		return e, schemaError("invalid signature key_id length")
	}
	if _, err = ParseTimestamp(e.SignedAt); err != nil {
		return e, err
	}
	f, present := m["official"]
	if e.SignerType == "orbifabric_official" {
		if !present {
			return e, schemaError("official signer omits official facts")
		}
		if e.Official, err = parseOfficial(f); err != nil {
			return e, err
		}
	} else if present {
		return e, schemaError("local signer carries official facts")
	}
	pk, err := canonicalBase64(e.PublicKey, 32)
	if err != nil {
		return e, err
	}
	if _, err = canonicalBase64(e.Signature, 64); err != nil {
		return e, err
	}
	if ContentIDForBytes(pk) != e.Fingerprint {
		return e, protocolError(ReasonBadSignature, "fingerprint disagrees with public key")
	}
	return e, nil
}

// RepresentationSigningInput returns ASCII
// "orbifabric.package.version-delivery-signature.v1" + LF + J(E without
// signature) for a schema-valid envelope (PKG-VDELIV-060).
func RepresentationSigningInput(ctx context.Context, e RepresentationSignature, l Limits) ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	if e.Signature == "" {
		e.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	}
	v := e.value(true)
	if err := validateOptionalValue(ctx, v, l, 0); err != nil {
		return nil, err
	}
	if _, err := parseRepresentationSignature(v); err != nil {
		return nil, err
	}
	b, err := CanonicalJSON(ctx, e.value(false), l)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(VersionDeliverySignatureDomain), '\n'), b...), nil
}

// verifyRepresentationSignature checks bindings to the descriptor and its
// recomputed digest, then strict Ed25519. Trust uses only the representation
// signature purpose; a VersionSignature trust rule never applies here.
func verifyRepresentationSignature(ctx context.Context, d VersionDeliveryDescriptor, digest ContentID, sid SignatureID, e RepresentationSignature, l Limits, trust TrustPolicy) (SignatureItem, error) {
	item := SignatureItem{SignatureID: sid, VersionID: d.VersionID, State: SignatureInvalid, Identity: IdentityUntrusted, ReasonCodes: []ReasonCode{ReasonBadSignature}}
	if e.SignatureID != sid || e.RepresentationID != d.RepresentationID || e.PackageID != d.PackageID || e.VersionID != d.VersionID || e.RepresentationDigest != digest {
		return item, nil
	}
	input, err := RepresentationSigningInput(ctx, e, l)
	if err != nil {
		return signatureFailure(item, err)
	}
	pk, _ := canonicalBase64(e.PublicKey, 32)
	sig, _ := canonicalBase64(e.Signature, 64)
	if err = VerifyEd25519Strict(ctx, pk, input, sig, l); err != nil {
		return signatureFailure(item, err)
	}
	item.State, item.ReasonCodes = SignatureValid, []ReasonCode{ReasonOK}
	if trust != nil {
		trusted, err := trust.Trusted(ctx, TrustRequest{Purpose: VersionDeliverySignatureDomain, PublicKey: bytes.Clone(pk), Official: officialJSON(e.Official)})
		if err != nil {
			item.State, item.Identity, item.ReasonCodes = SignatureNotChecked, IdentityUnknown, []ReasonCode{}
			return item, err
		}
		if trusted {
			item.Identity = IdentityTrusted
		}
	}
	return item, ctx.Err()
}

// ReadRepresentationSignature parses one representation signature envelope.
// Verification against a descriptor is VerifyVersionDelivery's job.
func ReadRepresentationSignature(ctx context.Context, r io.Reader, l Limits) (RepresentationSignature, error) {
	v, err := ReadProtocolJSON(ctx, r, l)
	if err != nil {
		return RepresentationSignature{}, err
	}
	return parseRepresentationSignature(v)
}

// TrustPin authorizes one public-key fingerprint for exactly one
// TrustRequest.Purpose. Use VersionSignatureTrustPin or
// RepresentationTrustPin so a pin cannot silently cover the other kind.
type TrustPin struct {
	Purpose     string
	Fingerprint ContentID
}

// VersionSignatureTrustPin trusts a key for VersionSignatures only.
func VersionSignatureTrustPin(fingerprint ContentID) TrustPin {
	return TrustPin{VersionSignatureDomain, fingerprint}
}

// RepresentationTrustPin trusts a key for representation signatures only.
// A VersionSignature pin, even for the same key, never makes a
// representation trusted (PKG-VDELIV-061).
func RepresentationTrustPin(fingerprint ContentID) TrustPin {
	return TrustPin{VersionDeliverySignatureDomain, fingerprint}
}

type pinnedTrust []TrustPin

// PinnedTrust is a TrustPolicy that matches the requested purpose and the
// fingerprint of the requested public key together; any other purpose is
// untrusted. Hosts with their own TrustPolicy must likewise key every rule
// on TrustRequest.Purpose, or VersionSignature trust leaks into
// representation trust.
func PinnedTrust(pins ...TrustPin) (TrustPolicy, error) {
	for _, p := range pins {
		if p.Purpose == "" {
			return nil, schemaError("trust pin without purpose")
		}
		if err := p.Fingerprint.Validate(); err != nil {
			return nil, err
		}
	}
	return pinnedTrust(slices.Clone(pins)), nil
}

func (p pinnedTrust) Trusted(ctx context.Context, r TrustRequest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	fingerprint := ContentIDForBytes(r.PublicKey)
	return slices.Contains(p, TrustPin{r.Purpose, fingerprint}), nil
}
