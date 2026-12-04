// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"time"

	pkg "github.com/orbifabric/package-go"
	"github.com/orbifabric/package-go/conformance"
)

type receiptVector struct {
	Warning string
	Key     struct {
		Seed        string `json:"seed_hex"`
		Public      string `json:"public_key_base64url"`
		Fingerprint string
	} `json:"receipt_key"`
	Golden struct {
		Fixture      string
		Kind         string
		Canonical    string `json:"subject_canonical_hex"`
		Digest       string `json:"subject_digest"`
		SigningInput string `json:"signing_input_hex"`
	} `json:"receipt_golden"`
	Shared struct {
		Fixtures             []string
		Runs                 int
		RepresentationID     pkg.RepresentationID `json:"representation_id"`
		RepresentationDigest pkg.ContentID        `json:"representation_digest"`
		ArtifactDigests      []pkg.ContentID      `json:"artifact_digests"`
	} `json:"shared_representation"`
	DeliveryDigest struct {
		Delivery  json.RawMessage
		Excluded  []string `json:"excluded_fields"`
		Canonical string   `json:"digest_input_canonical_hex"`
		Digest    string   `json:"delivery_digest"`
	} `json:"delivery_digest"`
}

func readReceiptVector(t *testing.T) receiptVector {
	t.Helper()
	b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "vectors/version-delivery.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v receiptVector
	if err = json.Unmarshal(b, &v); err != nil || v.Warning != "TEST ONLY — NEVER PRODUCTION" {
		t.Fatal(v.Warning, err)
	}
	return v
}

func receiptKey(t *testing.T, v receiptVector) ed25519.PrivateKey {
	t.Helper()
	key := ed25519.NewKeyFromSeed(decodeHex(t, v.Key.Seed))
	if base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != v.Key.Public || string(pkg.ContentIDForBytes(key.Public().(ed25519.PublicKey))) != v.Key.Fingerprint {
		t.Fatal("receipt test key")
	}
	return key
}

func receiptEnvelopeBytes(t *testing.T, id string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(readVDFixture(t, id).Input.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func receiptArtifactBytes(t *testing.T, id string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(readVDFixture(t, id).Input.Artifact.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func receiptFactsOf(t *testing.T, s pkg.EvidenceSubject) pkg.VersionDeliveryReceiptFacts {
	t.Helper()
	parse := func(s string) time.Time {
		v, err := pkg.ParseTimestamp(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	return pkg.VersionDeliveryReceiptFacts{EvidenceID: s.EvidenceID, PackageID: s.PackageID, VersionID: s.VersionID, RepresentationID: s.RepresentationID, RepresentationDigest: s.RepresentationDigest, ArtifactDigest: s.ArtifactDigest, Issuer: s.Issuer, DeliveryRef: s.DeliveryRef, RecipientRef: s.RecipientRef, CreatedAt: parse(s.CreatedAt), ObservedAt: parse(s.ObservedAt), Outcome: s.Outcome}
}

// The issuer side reproduces receipt_golden and the vd-receipt-valid envelope
// byte for byte (Ed25519 is deterministic).
func TestVersionDeliveryReceiptGoldenVector(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	v := readReceiptVector(t)
	key := receiptKey(t, v)
	if v.Golden.Fixture != "vd-receipt-valid" || v.Golden.Kind != pkg.VersionDeliveryReceiptKind {
		t.Fatal(v.Golden.Fixture, v.Golden.Kind)
	}
	raw := receiptEnvelopeBytes(t, v.Golden.Fixture)
	parsed, err := pkg.ReadEvidenceEnvelope(ctx, bytes.NewReader(raw), l)
	if err != nil || parsed.Kind != pkg.VersionDeliveryReceiptKind || parsed.Subject.Schema != pkg.VersionDeliveryReceiptSubjectSchema || parsed.Subject.VersionSubjectDigest != "" {
		t.Fatal(parsed, err)
	}
	subject, err := pkg.NewVersionDeliveryReceiptSubject(ctx, receiptFactsOf(t, parsed.Subject), l)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := pkg.EvidenceSubjectCanonicalJSON(ctx, subject, pkg.VersionDeliveryReceiptKind, l)
	if err != nil || hex.EncodeToString(canonical) != v.Golden.Canonical {
		t.Fatalf("subject canonical bytes %s %v", canonical, err)
	}
	digest, err := pkg.EvidenceSubjectDigest(ctx, subject, pkg.VersionDeliveryReceiptKind, l)
	if err != nil || string(digest) != v.Golden.Digest {
		t.Fatal(digest, err)
	}
	signer := &selectedTestSigner{private: key, profile: pkg.SigningProfile{PublicKey: key.Public().(ed25519.PublicKey)}}
	envelope, encoded, err := pkg.SignVersionDeliveryReceipt(ctx, subject, signer, pkg.SignVersionDeliveryReceiptRequest{KeyID: parsed.KeyID, PublicKey: key.Public().(ed25519.PublicKey)}, l)
	if err != nil || signer.signCalls != 1 {
		t.Fatal(err)
	}
	input, err := pkg.EvidenceSigningInput(ctx, envelope, l)
	if err != nil || hex.EncodeToString(input) != v.Golden.SigningInput || len(input) != 1153 {
		t.Fatal("receipt signing input", len(input), err)
	}
	want, err := pkg.ReadCanonicalJSON(ctx, bytes.NewReader(raw), l)
	if err != nil || !bytes.Equal(encoded, want) || envelope.Signature != parsed.Signature {
		t.Fatalf("issued receipt differs:\n%s\n%s %v", encoded, want, err)
	}
	got, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(encoded), nil, l, nil)
	if err != nil || got.Result.Receipt != pkg.ReceiptValid || got.Result.ReceiptRepresentation != pkg.ReceiptMatchNotChecked || got.Result.MatchesArtifact() {
		t.Fatalf("%+v %v", got.Result, err)
	}
	// The issuer never falls back to another key and never accepts a wrong response.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	for name, s := range map[string]*selectedTestSigner{
		"profile key changed": {private: key, profile: pkg.SigningProfile{PublicKey: other.Public().(ed25519.PublicKey)}},
		"other private key":   {private: other, profile: pkg.SigningProfile{PublicKey: key.Public().(ed25519.PublicKey)}},
	} {
		if _, b, err := pkg.SignVersionDeliveryReceipt(ctx, subject, s, pkg.SignVersionDeliveryReceiptRequest{KeyID: "k", PublicKey: key.Public().(ed25519.PublicKey)}, l); b != nil {
			t.Fatal(name, "issued", err)
		} else {
			requireCode(t, err, pkg.ReasonBadSignature)
		}
	}
	// Subject facts are schema-checked before anything is signed.
	bad := receiptFactsOf(t, parsed.Subject)
	for name, edit := range map[string]func(*pkg.VersionDeliveryReceiptFacts){
		"recipient e-mail":  func(f *pkg.VersionDeliveryReceiptFacts) { f.RecipientRef = "reviewer@example.test" },
		"empty delivery":    func(f *pkg.VersionDeliveryReceiptFacts) { f.DeliveryRef = "" },
		"long ref":          func(f *pkg.VersionDeliveryReceiptFacts) { f.DeliveryRef = string(bytes.Repeat([]byte("a"), 129)) },
		"leading separator": func(f *pkg.VersionDeliveryReceiptFacts) { f.RecipientRef = "-x" },
		"unknown outcome":   func(f *pkg.VersionDeliveryReceiptFacts) { f.Outcome = "opened" },
		"no issuer":         func(f *pkg.VersionDeliveryReceiptFacts) { f.Issuer = "" },
		"bad artifact":      func(f *pkg.VersionDeliveryReceiptFacts) { f.ArtifactDigest = "sha256:XYZ" },
	} {
		f := bad
		edit(&f)
		if _, err := pkg.NewVersionDeliveryReceiptSubject(ctx, f, l); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	// A receipt subject never carries VersionSubject or Delivery facts.
	mixed := subject
	mixed.VersionSubjectDigest = digest
	if _, err := pkg.EvidenceSubjectDigest(ctx, mixed, pkg.VersionDeliveryReceiptKind, l); err == nil {
		t.Fatal("mixed subject accepted")
	}
	if _, err := pkg.EvidenceSubjectDigest(ctx, subject, "delivery_receipt", l); err == nil {
		t.Fatal("single-version facts accepted under delivery_receipt")
	}
}

// Issuer trust uses the shared delivery receipt purpose and is reported
// apart from the PKG-VDELIV-066 results.
func TestVersionDeliveryReceiptIssuerTrust(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	v := readReceiptVector(t)
	raw := receiptEnvelopeBytes(t, "vd-receipt-valid")
	fingerprint := pkg.ContentID(v.Key.Fingerprint)
	for name, c := range map[string]struct {
		pins []pkg.TrustPin
		want pkg.IdentityState
	}{
		"receipt purpose":    {[]pkg.TrustPin{{Purpose: pkg.DeliveryReceiptPurpose, Fingerprint: fingerprint}}, pkg.IdentityTrusted},
		"version purpose":    {[]pkg.TrustPin{pkg.VersionSignatureTrustPin(fingerprint), pkg.RepresentationTrustPin(fingerprint)}, pkg.IdentityUntrusted},
		"own subject schema": {[]pkg.TrustPin{{Purpose: pkg.VersionDeliveryReceiptSubjectSchema, Fingerprint: fingerprint}}, pkg.IdentityUntrusted},
	} {
		trust, err := pkg.PinnedTrust(c.pins...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), nil, l, trust)
		if err != nil || got.Identity != c.want || got.Result.Receipt != pkg.ReceiptValid || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonOK}) {
			t.Fatal(name, got.Identity, got.Result, err)
		}
	}
	var seen pkg.TrustRequest
	failure := errors.New("Host trust store unavailable")
	got, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), nil, l, trustFunc(func(_ context.Context, r pkg.TrustRequest) (bool, error) {
		seen = r
		return false, failure
	}))
	if !errors.Is(err, failure) || got.Identity != pkg.IdentityUnknown || seen.Purpose != pkg.DeliveryReceiptPurpose || seen.Issuer != "TEST ONLY" || seen.KeyID != "test-only-key-c" {
		t.Fatal(got, seen, err)
	}
	// An INVALID receipt never consults trust.
	called := false
	got, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(receiptEnvelopeBytes(t, "vd-receipt-bad-signature")), nil, l, trustFunc(func(context.Context, pkg.TrustRequest) (bool, error) {
		called = true
		return true, nil
	}))
	if err != nil || called || got.Identity != pkg.IdentityUnknown || got.Result.Receipt != pkg.ReceiptInvalid {
		t.Fatal(got, err)
	}
}

func TestVersionDeliveryReceiptArtifactInputs(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	raw := receiptEnvelopeBytes(t, "vd-receipt-valid")
	zipBytes := receiptArtifactBytes(t, "vd-receipt-valid")
	reordered := receiptArtifactBytes(t, "vd-receipt-artifact-mismatch")
	verify := func(a *pkg.VersionDeliveryReceiptArtifact) pkg.VersionDeliveryReceiptVerification {
		t.Helper()
		got, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), a, l, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	// An unpacked tree without the raw bytes proves the representation only.
	got := verify(&pkg.VersionDeliveryReceiptArtifact{Tree: zipSource(t, zipBytes, l)})
	if got.Result.ReceiptRepresentation != pkg.ReceiptMatch || got.Result.ReceiptArtifact != pkg.ReceiptMatchNotChecked || got.ArtifactDigest != nil || got.Artifact == nil || got.Artifact.RepresentationID != "019b0000-0000-7000-8000-00000000040e" {
		t.Fatalf("%+v", got)
	}
	digest, _, err := pkg.ArtifactDigestOf(ctx, bytes.NewReader(zipBytes), l)
	if err != nil {
		t.Fatal(err)
	}
	if got = verify(&pkg.VersionDeliveryReceiptArtifact{Tree: zipSource(t, zipBytes, l), Digest: &digest}); !got.Result.MatchesArtifact() {
		t.Fatalf("%+v", got.Result)
	}
	// Same representation, another ZIP writing: representation MATCH, bytes MISMATCH.
	got = verify(&pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: reordered}})
	if got.Result.ReceiptRepresentation != pkg.ReceiptMatch || got.Result.ReceiptArtifact != pkg.ReceiptMismatch || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonReceiptArtifactMismatch}) {
		t.Fatalf("%+v", got.Result)
	}
	// Bytes that are not a ZIP: both MISMATCH, never an error.
	got = verify(&pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: []byte("not a zip")}})
	if got.Result.ReceiptRepresentation != pkg.ReceiptMismatch || got.Result.ReceiptArtifact != pkg.ReceiptMismatch || got.Artifact != nil {
		t.Fatalf("%+v", got.Result)
	}
	// An unsafe archive (duplicate entry) is not safely readable: MISMATCH.
	dup, _ := base64.StdEncoding.DecodeString(readVDFixture(t, "vd-zip-duplicate").Input.Bytes)
	if got = verify(&pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: dup}}); got.Result.ReceiptRepresentation != pkg.ReceiptMismatch {
		t.Fatalf("%+v", got.Result)
	}
	// Argument and Host errors are errors, not results.
	for name, a := range map[string]*pkg.VersionDeliveryReceiptArtifact{
		"none":             {},
		"both":             {Archive: &testArchiveSource{data: zipBytes}, Tree: zipSource(t, zipBytes, l)},
		"digest + archive": {Archive: &testArchiveSource{data: zipBytes}, Digest: &digest},
	} {
		if _, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), a, l, nil); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	hostFailure := errors.New("artifact store offline")
	if _, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: zipBytes, beginError: hostFailure}}, l, nil); !errors.Is(err, hostFailure) {
		t.Fatal(err)
	}
	// An artifact refused by resource policy cannot be read safely: MISMATCH
	// (PKG-VDELIV-066) with RESOURCE_LIMIT, never an error and never MATCH.
	small := l
	small.MaxTotalBytes = int64(len(zipBytes) - 1)
	got, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: zipBytes}}, small, nil)
	if err != nil || got.Result.Receipt != pkg.ReceiptValid || got.Result.ReceiptRepresentation != pkg.ReceiptMismatch || got.Result.ReceiptArtifact != pkg.ReceiptMismatch || got.ArtifactDigest != nil || got.Artifact != nil || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonReceiptRepresentationMismatch, pkg.ReasonReceiptArtifactMismatch, pkg.ReasonResourceLimit}) {
		t.Fatalf("%+v %v", got, err)
	}
	few := l
	few.MaxEntries = 20 // below the 23 artifact entries, above the envelope collections
	got, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: zipBytes}}, few, nil)
	if err != nil || got.Result.ReceiptRepresentation != pkg.ReceiptMismatch || got.Result.ReceiptArtifact != pkg.ReceiptMatch || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonReceiptRepresentationMismatch, pkg.ReasonResourceLimit}) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Tree: zipSource(t, zipBytes, few)}, few, nil); err != nil || got.Result.ReceiptRepresentation != pkg.ReceiptMismatch || got.Result.ReceiptArtifact != pkg.ReceiptMatchNotChecked {
		t.Fatalf("%+v %v", got, err)
	}
	// The digest and the representation come from one archive observation,
	// which must stay stable until both are read.
	once := &testArchiveSource{data: zipBytes}
	if got = verify(&pkg.VersionDeliveryReceiptArtifact{Archive: once}); !got.Result.MatchesArtifact() || once.begins != 1 || once.closes != 1 || once.checks == 0 {
		t.Fatalf("%+v begins=%d closes=%d checks=%d", got.Result, once.begins, once.closes, once.checks)
	}
	_, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: zipBytes, checkError: pkg.ErrUnstableWorkingTree}}, l, nil)
	if !errors.Is(err, pkg.ErrUnstableWorkingTree) {
		t.Fatal(err)
	}
	readFailure := errors.New("artifact read failed")
	if _, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(raw), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: zipBytes, readError: readFailure}}, l, nil); !errors.Is(err, readFailure) {
		t.Fatal(err)
	}
	// Malformed envelope bytes are an INVALID receipt.
	for name, b := range map[string][]byte{"not JSON": []byte("{"), "array": []byte("[]"), "empty object": []byte("{}")} {
		got, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(b), nil, l, nil)
		if err != nil || got.Result.Receipt != pkg.ReceiptInvalid || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonInvalidEvidence}) || got.Envelope != nil {
			t.Fatal(name, got, err)
		}
	}
	// A fingerprint that disagrees with the key is BAD_SIGNATURE (PKG-VDELIV-066).
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["fingerprint"] = string(pkg.ContentIDForBytes([]byte("other")))
	got, err = pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(jsonBytes(t, m)), nil, l, nil)
	if err != nil || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonBadSignature}) {
		t.Fatal(got.Result, err)
	}
}

// PKG-VDELIV-065: the single-version receipt is never embedded in a Package,
// and delivery.json never references it.
func TestEmbeddedVersionDeliveryReceiptIsInvalidEvidence(t *testing.T) {
	ctx := context.Background()
	l := pkg.DefaultLimits()
	s := treeFixture(t, "later-evidence-append")
	id := pkg.EvidenceID(memoryID(77))
	subject, err := pkg.NewVersionDeliveryReceiptSubject(ctx, pkg.VersionDeliveryReceiptFacts{EvidenceID: id, PackageID: pkg.PackageID(memoryID(1)), VersionID: pkg.VersionID(memoryID(2)), RepresentationID: pkg.RepresentationID(memoryID(78)), RepresentationDigest: pkg.ContentIDForBytes([]byte("r")), ArtifactDigest: pkg.ContentIDForBytes([]byte("a")), Issuer: "TEST ONLY", DeliveryRef: string(memoryID(79)), RecipientRef: string(memoryID(80)), CreatedAt: testTime, ObservedAt: testTime, Outcome: "received"}, l)
	if err != nil {
		t.Fatal(err)
	}
	key := vectorPrivate(t)
	_, b, err := pkg.SignVersionDeliveryReceipt(ctx, subject, &selectedTestSigner{private: key, profile: pkg.SigningProfile{PublicKey: key.Public().(ed25519.PublicKey)}}, pkg.SignVersionDeliveryReceiptRequest{KeyID: "test-only-key", PublicKey: key.Public().(ed25519.PublicKey)}, l)
	if err != nil {
		t.Fatal(err)
	}
	s.addFile(evidencePath(id), b)
	report, err := pkg.VerifyEvidence(ctx, s, l, supportAllVocabulary(), nil)
	if err != nil || report.State != pkg.EvidenceInvalid {
		t.Fatal(report, err)
	}
	found := false
	for _, item := range report.Items {
		if item.EvidenceID == id {
			found = item.State == pkg.EvidenceInvalid && slices.Equal(item.ReasonCodes, []pkg.ReasonCode{pkg.ReasonInvalidEvidence}) && item.Kind == pkg.VersionDeliveryReceiptKind
		}
	}
	if !found {
		t.Fatal(report.Items)
	}
	// evidence_refs accept only the four Package evidence kinds.
	d := deliveriesFromSource(t, treeFixture(t, "later-evidence-append"))[0]
	d.EvidenceRefs = append(d.EvidenceRefs, pkg.EvidenceRef{EvidenceID: id, Kind: pkg.VersionDeliveryReceiptKind})
	_, err = pkg.ReadDelivery(ctx, bytes.NewReader(jsonBytes(t, d)), l)
	requireCode(t, err, pkg.ReasonInvalidSchema)
	if schema, err := pkg.EvidenceSubjectSchema(pkg.VersionDeliveryReceiptKind); err != nil || schema != pkg.VersionDeliveryReceiptSubjectSchema {
		t.Fatal(schema, err)
	}
}

// delivery_digest excludes evidence_refs, title, message and sender_profile
// (PKG-CONTRACT-015); the vector fixes the canonical input and digest.
func TestDeliveryDigestExcludesDisplayFields(t *testing.T) {
	ctx := context.Background()
	l := pkg.DefaultLimits()
	v := readReceiptVector(t).DeliveryDigest
	if !slices.Equal(v.Excluded, []string{"evidence_refs", "message", "sender_profile", "title"}) {
		t.Fatal(v.Excluded)
	}
	d, err := pkg.ReadDelivery(ctx, bytes.NewReader(v.Delivery), l)
	if err != nil || d.Title == nil || d.Message == nil || d.SenderProfile == nil || d.SenderProfile.VersionName != "v3" {
		t.Fatal(d, err)
	}
	digest, err := pkg.DeliveryDigest(ctx, d, l)
	if err != nil || string(digest) != v.Digest || string(pkg.ContentIDForBytes(decodeHex(t, v.Canonical))) != v.Digest {
		t.Fatal(digest, err)
	}
	var m map[string]any
	_ = json.Unmarshal(v.Delivery, &m)
	for _, k := range v.Excluded {
		delete(m, k)
	}
	if canonical, err := pkg.CanonicalJSON(ctx, m, l); err != nil || hex.EncodeToString(canonical) != v.Canonical {
		t.Fatal("digest input", err)
	}
	// Display fields can change or disappear without changing the digest.
	other, message := "Another title", "Another message"
	changed := d
	changed.Title, changed.Message, changed.SenderProfile = &other, &message, nil
	if got, err := pkg.DeliveryDigest(ctx, changed, l); err != nil || got != digest {
		t.Fatal(got, err)
	}
	channel := "courier"
	changed.Channel = &channel
	if got, _ := pkg.DeliveryDigest(ctx, changed, l); got == digest {
		t.Fatal("channel is receipt-bound")
	}
	// delivery.json round-trips the display fields and validates the profile.
	back, err := pkg.ReadDelivery(ctx, bytes.NewReader(jsonBytes(t, d)), l)
	if err != nil || *back.Title != *d.Title || *back.SenderProfile != *d.SenderProfile {
		t.Fatal(back, err)
	}
	for name, p := range map[string]pkg.SenderProfile{
		"http":         {ProfileID: d.SenderProfile.ProfileID, Address: "http://cloud.example.test/p/x", VersionName: "v3"},
		"query":        {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/p/x?a=1", VersionName: "v3"},
		"fragment":     {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/p/x#a", VersionName: "v3"},
		"userinfo":     {ProfileID: d.SenderProfile.ProfileID, Address: "https://user@cloud.example.test/p/x", VersionName: "v3"},
		"space":        {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/p/a b", VersionName: "v3"},
		"backslash":    {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test\\p", VersionName: "v3"},
		"no host":      {ProfileID: d.SenderProfile.ProfileID, Address: "https:///p", VersionName: "v3"},
		"empty name":   {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/p/x", VersionName: ""},
		"long name":    {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/p/x", VersionName: string(bytes.Repeat([]byte("n"), 65))},
		"not UUIDv7":   {ProfileID: "not-a-uuid", Address: "https://cloud.example.test/p/x", VersionName: "v3"},
		"long address": {ProfileID: d.SenderProfile.ProfileID, Address: "https://cloud.example.test/" + string(bytes.Repeat([]byte("p"), 2048)), VersionName: "v3"},
	} {
		bad := d
		bad.SenderProfile = &p
		if _, err := pkg.ReadDelivery(ctx, bytes.NewReader(jsonBytes(t, bad)), l); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	for _, address := range []string{"https://cloud.example.test", "https://cloud.example.test/", "https://cloud.example.test/p/@desk", "https://例子.测试/主页"} {
		ok := d
		ok.SenderProfile = &pkg.SenderProfile{ProfileID: d.SenderProfile.ProfileID, Address: address, VersionName: "版本三"}
		if _, err := pkg.ReadDelivery(ctx, bytes.NewReader(jsonBytes(t, ok)), l); err != nil {
			t.Fatal(address, err)
		}
	}
}

func TestCreateDeliveryCarriesUnsignedDisplayFields(t *testing.T) {
	ctx := context.Background()
	s := treeFixture(t, "multi-delivery")
	title, message := "Filing for review", "Please countersign by Friday."
	profile := pkg.SenderProfile{ProfileID: memoryID(90), Address: "https://cloud.example.test/p/filing_desk", VersionName: "v3"}
	request := pkg.DeliveryRequest{VersionID: pkg.VersionID(memoryID(2)), At: testTime, SignatureIDs: []pkg.SignatureID{pkg.SignatureID(memoryID(20))}, Title: &title, Message: &message, SenderProfile: &profile}
	var approved []byte
	d, err := pkg.CreateDelivery(ctx, s, request, pkg.DefaultLimits(), supportAllVocabulary(), factPolicyFunc(func(_ context.Context, docs map[string][]byte) error {
		for _, b := range docs {
			approved = bytes.Clone(b)
		}
		return nil
	}))
	if err != nil || *d.Title != title || *d.Message != message || *d.SenderProfile != profile {
		t.Fatal(d, err)
	}
	back, err := pkg.ReadDelivery(ctx, bytes.NewReader(approved), pkg.DefaultLimits())
	if err != nil || *back.SenderProfile != profile || *back.Title != title {
		t.Fatal(string(approved), err)
	}
	plain := d
	plain.Title, plain.Message, plain.SenderProfile = nil, nil, nil
	a, _ := pkg.DeliveryDigest(ctx, d, pkg.DefaultLimits())
	b, _ := pkg.DeliveryDigest(ctx, plain, pkg.DefaultLimits())
	if a != b || a == "" {
		t.Fatal("display fields entered delivery_digest")
	}
	profile.Address = "https://cloud.example.test/p?token=secret"
	_, err = pkg.CreateDelivery(ctx, treeFixture(t, "multi-delivery"), request, pkg.DefaultLimits(), supportAllVocabulary(), factPolicyFunc(approveFacts))
	requireCode(t, err, pkg.ReasonInvalidSchema)
}

// G3/G4: the streaming artifact digest equals the writer's, and Inspect reads
// the representation identity without reading payload or verifying signatures.
func TestArtifactDigestAndInspect(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	plan := signDelivery(t, planDelivery(t, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig}}))
	var artifact bytes.Buffer
	written, err := pkg.WriteZIP(ctx, plan.Source(), &artifact, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6}, l, pkg.VersionDeliverySupport())
	if err != nil {
		t.Fatal(err)
	}
	digest, size, err := pkg.ArtifactDigestOf(ctx, bytes.NewReader(artifact.Bytes()), l)
	if err != nil || digest != written.ArtifactDigest || size != written.Bytes {
		t.Fatal(digest, size, written, err)
	}
	small := l
	small.MaxTotalBytes = size - 1
	_, _, err = pkg.ArtifactDigestOf(ctx, bytes.NewReader(artifact.Bytes()), small)
	requireCode(t, err, pkg.ReasonResourceLimit)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err = pkg.ArtifactDigestOf(cancelled, bytes.NewReader(artifact.Bytes()), l); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	id, err := pkg.InspectVersionDeliveryZIP(ctx, &testArchiveSource{data: artifact.Bytes()}, l)
	if err != nil || id.RepresentationID != plan.Descriptor().RepresentationID || id.RepresentationDigest != plan.RepresentationDigest() || id.PackageID != plan.Descriptor().PackageID || id.VersionID != vdV3 || !slices.Equal(id.VersionSignatureIDs, []pkg.SignatureID{vdSig}) || len(id.RepresentationSignatureIDs) != 1 || id.RepresentationSignatureIDs[0] != plan.RepresentationSignatures()[0].SignatureID {
		t.Fatalf("%+v %v", id, err)
	}
	// Payload is never compared and signatures are never verified here.
	for _, fixture := range []string{"vd-payload-tampered", "vd-representation-signature-invalid"} {
		tree := vdTree(t, fixture)
		var out bytes.Buffer
		if err := writeRawZIP(&out, tree); err != nil {
			t.Fatal(err)
		}
		if _, err := pkg.InspectVersionDeliveryZIP(ctx, &testArchiveSource{data: out.Bytes()}, l); err != nil {
			t.Fatal(fixture, err)
		}
	}
	dup, _ := base64.StdEncoding.DecodeString(readVDFixture(t, "vd-zip-duplicate").Input.Bytes)
	_, err = pkg.InspectVersionDeliveryZIP(ctx, &testArchiveSource{data: dup}, l)
	requireCode(t, err, pkg.ReasonUnsafeArchive)
	complete, _ := zipFixture(t, "zip-wrapped")
	if _, err = pkg.InspectVersionDeliveryZIP(ctx, &testArchiveSource{data: complete}, l); !errors.Is(err, pkg.ErrNotVersionDelivery) {
		t.Fatal(err)
	}
}

// writeRawZIP stores a fixture tree as-is (no validation) under one wrapper.
func writeRawZIP(out *bytes.Buffer, tree *memorySource) error {
	w := zip.NewWriter(out)
	for _, e := range tree.entries {
		if e.Kind != "file" {
			continue
		}
		f, err := w.CreateHeader(&zip.FileHeader{Name: "Filing/" + e.Path, Method: zip.Store})
		if err != nil {
			return err
		}
		if _, err = f.Write(tree.data[e.Path]); err != nil {
			return err
		}
	}
	return w.Close()
}
