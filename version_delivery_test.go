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
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	pkg "github.com/orbifabric/package-go"
	"github.com/orbifabric/package-go/conformance"
)

const (
	vdV1  = pkg.VersionID("019b0000-0000-7000-8000-000000000010")
	vdV3  = pkg.VersionID("019b0000-0000-7000-8000-000000000030")
	vdSig = pkg.SignatureID("019b0000-0000-7000-8000-000000000301")
	vdExt = ".packtell/extensions/orbifabric.package.version-delivery/"
)

var (
	vdCreatedAt = time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	vdSignedAt  = time.Date(2026, 12, 1, 5, 0, 1, 0, time.UTC)
)

// vdEntropy is a fixed, non-repeating TEST ONLY stream.
func vdEntropy() io.Reader {
	b := make([]byte, 4096)
	for i := range b {
		b[i] = byte(i*7 + i/256)
	}
	return bytes.NewReader(b)
}

// scopedVersionSource is the Host view PlanVersionDelivery expects: one
// Version's documents and signatures plus the committed objects of its
// manifest, built here from a delivered fixture's payload.
func scopedVersionSource(t *testing.T, id string) *memorySource {
	t.Helper()
	tree := vdTree(t, id)
	s := &memorySource{data: map[string][]byte{}}
	for _, e := range tree.entries {
		p := strings.TrimSuffix(e.Path, "/")
		switch {
		case e.Kind != "file" || p == ".packtell/format.json" || p == ".packtell/HEAD" || strings.HasPrefix(p, vdExt):
		case strings.HasPrefix(p, ".packtell/"):
			s.addFile(p, tree.data[e.Path])
		default:
			ref := pkg.ContentObjectRef{ContentID: pkg.ContentIDForBytes(tree.data[e.Path]), Size: int64(len(tree.data[e.Path]))}
			object, err := ref.ObjectPath()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := s.data[object]; !ok {
				s.addFile(object, tree.data[e.Path])
			}
		}
	}
	return s
}

func planDelivery(t *testing.T, source pkg.SnapshotSource, request pkg.VersionDeliveryRequest) pkg.VersionDeliveryPlan {
	t.Helper()
	if request.At.IsZero() {
		request.At = vdCreatedAt
	}
	if request.Entropy == nil {
		request.Entropy = vdEntropy()
	}
	request.HostCommitted = true // ignored when the observation carries HEAD
	plan, err := pkg.PlanVersionDelivery(context.Background(), source, request, conformancePolicy(), pkg.CompleteSupport())
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func deliverySignRequest(t *testing.T) pkg.SignVersionDeliveryRequest {
	t.Helper()
	return pkg.SignVersionDeliveryRequest{At: vdSignedAt, KeyID: "test-only-key", SignerType: "local_device", PublicKey: vectorPrivate(t).Public().(ed25519.PublicKey), Entropy: vdEntropy()}
}

func signDelivery(t *testing.T, plan pkg.VersionDeliveryPlan) pkg.VersionDeliveryPlan {
	t.Helper()
	signed, envelope, err := pkg.SignVersionDelivery(context.Background(), plan, selectedSigner(t), deliverySignRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if envelope.RepresentationDigest != plan.RepresentationDigest() || len(plan.RepresentationSignatures()) != 0 || len(signed.RepresentationSignatures()) != 1 {
		t.Fatal("signing must return a new plan over the same digest", envelope)
	}
	return signed
}

// readPlanTree reads every planned file back through the codec-facing Source.
func readPlanTree(t *testing.T, plan pkg.VersionDeliveryPlan) ([]pkg.TreeEntry, map[string][]byte) {
	t.Helper()
	ctx := context.Background()
	s, err := plan.Source().BeginSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entries, err := s.List(ctx, conformancePolicy().MaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	data := map[string][]byte{}
	for _, e := range entries {
		if e.Kind != "file" {
			continue
		}
		r, err := s.Open(ctx, e.Path)
		if err != nil {
			t.Fatal(err)
		}
		data[e.Path], err = io.ReadAll(r)
		if err = errors.Join(err, r.Close()); err != nil {
			t.Fatal(e.Path, err)
		}
	}
	return entries, data
}

func preflightedFixture(t *testing.T, s *memorySource) []pkg.TreeEntry {
	t.Helper()
	entries, err := pkg.PreflightTree(context.Background(), s.entries, conformancePolicy())
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// The writer reproduces the spec's signed V3 delivery byte for byte, except
// for the newly allocated representation_id and representation signature.
func TestPlanVersionDeliveryReproducesSpecRepresentation(t *testing.T) {
	ctx := context.Background()
	source := scopedVersionSource(t, "vd-single-version-v3")
	plan := signDelivery(t, planDelivery(t, source, pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig}}))
	for _, p := range source.opens {
		if !strings.HasPrefix(p, ".packtell/package.json") && !strings.HasPrefix(p, ".packtell/versions/"+string(vdV3)+"/") && !strings.HasPrefix(p, ".packtell/objects/") && p != ".packtell/verification/versions/"+string(vdV3)+"/"+string(vdSig)+".json" {
			t.Fatal("planning read outside the selected Version", p)
		}
	}
	fixture := vdTree(t, "vd-single-version-v3")
	entries, data := readPlanTree(t, plan)
	strip := func(es []pkg.TreeEntry) []pkg.TreeEntry {
		return slices.DeleteFunc(slices.Clone(es), func(e pkg.TreeEntry) bool {
			return strings.HasPrefix(e.Path, vdExt+"signatures/") || e.Path == vdExt+"representation.json"
		})
	}
	if !slices.Equal(strip(entries), strip(preflightedFixture(t, fixture))) {
		t.Fatalf("planned tree differs:\n%v\n%v", strip(entries), strip(preflightedFixture(t, fixture)))
	}
	for p, b := range fixture.data {
		if strings.HasPrefix(p, vdExt) {
			continue
		}
		if !bytes.Equal(data[p], b) {
			t.Fatalf("%s differs from the spec representation", p)
		}
	}
	want, err := pkg.ReadVersionDelivery(ctx, fixture, conformancePolicy(), pkg.CompleteSupport())
	if err != nil {
		t.Fatal(err)
	}
	got := plan.Descriptor()
	if got.RepresentationID == want.Descriptor.RepresentationID || pkg.UUID(got.RepresentationID).Validate() != nil {
		t.Fatal("representation_id must be newly allocated UUIDv7", got.RepresentationID)
	}
	got.RepresentationID = want.Descriptor.RepresentationID
	digest, err := pkg.RepresentationDigest(ctx, got, conformancePolicy())
	if err != nil || digest != want.RepresentationDigest {
		t.Fatalf("descriptor differs from the spec: %v %v", digest, err)
	}
	verified, err := pkg.VerifyVersionDelivery(ctx, plan.Source(), conformancePolicy(), pkg.VerificationOptions{})
	if err != nil || !verified.Result.FormalDelivery() || verified.Result.Signature != pkg.SignatureValid || verified.Result.HistoryCompleteness != pkg.HistoryNotApplicable {
		t.Fatalf("%+v %v", verified.Result, err)
	}
	if verified.Delivery.Delivery.RepresentationDigest != plan.RepresentationDigest() || len(verified.Delivery.RepresentationSignatures.Items) != 1 {
		t.Fatal(verified.Delivery)
	}
}

func TestVersionDeliveryGoldenVector(t *testing.T) {
	ctx := context.Background()
	b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "vectors/version-delivery.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Warning string
		Key     struct {
			Seed        string `json:"seed_hex"`
			Public      string `json:"public_key_base64url"`
			Fingerprint string
		} `json:"representation_key"`
		Golden struct {
			Fixture      string
			Canonical    string `json:"representation_canonical_hex"`
			Digest       string `json:"representation_digest"`
			SignatureID  string `json:"signature_id"`
			SigningInput string `json:"signing_input_hex"`
		}
	}
	if err = json.Unmarshal(b, &v); err != nil || v.Warning != "TEST ONLY — NEVER PRODUCTION" {
		t.Fatal(v.Warning, err)
	}
	second := ed25519.NewKeyFromSeed(decodeHex(t, v.Key.Seed))
	if base64.RawURLEncoding.EncodeToString(second.Public().(ed25519.PublicKey)) != v.Key.Public || string(pkg.ContentIDForBytes(second.Public().(ed25519.PublicKey))) != v.Key.Fingerprint {
		t.Fatal("second test key")
	}
	tree := vdTree(t, v.Golden.Fixture)
	d, err := pkg.ReadVersionDelivery(ctx, tree, conformancePolicy(), pkg.CompleteSupport())
	if err != nil || string(d.RepresentationDigest) != v.Golden.Digest {
		t.Fatal(d.RepresentationDigest, err)
	}
	canonical, err := pkg.ReadCanonicalJSON(ctx, bytes.NewReader(tree.data[vdExt+"representation.json"]), conformancePolicy())
	if err != nil || hex.EncodeToString(canonical) != v.Golden.Canonical {
		t.Fatal("representation canonical bytes", err)
	}
	envelope, err := pkg.ReadRepresentationSignature(ctx, bytes.NewReader(tree.data[vdExt+"signatures/"+v.Golden.SignatureID+".json"]), conformancePolicy())
	if err != nil {
		t.Fatal(err)
	}
	input, err := pkg.RepresentationSigningInput(ctx, envelope, conformancePolicy())
	if err != nil || hex.EncodeToString(input) != v.Golden.SigningInput {
		t.Fatal("representation signing input", err)
	}
	if base64.RawURLEncoding.EncodeToString(ed25519.Sign(vectorPrivate(t), input)) != envelope.Signature {
		t.Fatal("deterministic test-key signature")
	}
}

func TestVersionDeliveryCodecsRoundTrip(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	title, purpose := "Filing for review", "review"
	plan := signDelivery(t, planDelivery(t, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, Attachment: &pkg.VersionDeliveryAttachmentFacts{Title: &title, Purpose: &purpose}}))
	if plan.Attachment() == nil || len(plan.Descriptor().VersionSignatureIDs) != 0 {
		t.Fatal(plan.Descriptor())
	}
	host := &transferMemoryHost{}
	published, err := pkg.PublishDirectory(ctx, plan.Source(), host, l, pkg.VersionDeliverySupport())
	if err != nil || !host.tx.published || published.HEAD != pkg.HEAD(vdV3) {
		t.Fatal(published, err)
	}
	for _, e := range host.tx.source.entries {
		for _, forbidden := range []string{".packtell/objects", ".packtell/metadata", ".packtell/history", ".packtell/evidence", ".packtell/versions/" + string(vdV1)} {
			if strings.HasPrefix(e.Path, forbidden) {
				t.Fatal("forbidden path written", e.Path)
			}
		}
	}
	got, err := pkg.VerifyVersionDelivery(ctx, host.tx.source, l, pkg.VerificationOptions{})
	if err != nil || !got.Result.FormalDelivery() || got.Result.Signature != pkg.SignatureAbsent || got.Delivery.Delivery.Attachment == nil {
		t.Fatalf("%+v %v", got.Result, err)
	}
	if _, err = pkg.PublishDirectory(ctx, plan.Source(), &transferMemoryHost{}, l, pkg.CompleteSupport()); err == nil {
		t.Fatal("a writer without the capability accepted a representation")
	} else {
		requireCode(t, err, pkg.ReasonUnknownRequiredCapability)
	}
	var artifact bytes.Buffer
	written, err := pkg.WriteZIP(ctx, plan.Source(), &artifact, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6}, l, pkg.VersionDeliverySupport())
	if err != nil || written.HEAD != pkg.HEAD(vdV3) {
		t.Fatal(written, err)
	}
	got, err = pkg.VerifyVersionDelivery(ctx, zipSource(t, artifact.Bytes(), l), l, pkg.VerificationOptions{})
	if err != nil || !got.Result.FormalDelivery() || !slices.Contains(got.Delivery.Delivery.Entries, pkg.TreeEntry{Path: "Empty", Kind: "directory"}) {
		t.Fatalf("%+v %v", got.Result, err)
	}
	legacy, err := pkg.Verify(ctx, zipSource(t, artifact.Bytes(), l), l, pkg.VerificationOptions{Support: pkg.CompleteSupport()})
	if legacy.Result.Recognition != pkg.Unsupported || legacy.Result.Structure != pkg.StructureNotChecked {
		t.Fatal("legacy reader did not fail closed", legacy.Result)
	}
	requireCode(t, err, pkg.ReasonUnknownRequiredCapability)
	// An unsigned plan is written as an unsigned copy, never a formal one.
	unsigned := planDelivery(t, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3})
	artifact.Reset()
	if _, err = pkg.WriteZIP(ctx, unsigned.Source(), &artifact, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store}, l, pkg.VersionDeliverySupport()); err != nil {
		t.Fatal(err)
	}
	got, err = pkg.VerifyVersionDelivery(ctx, zipSource(t, artifact.Bytes(), l), l, pkg.VerificationOptions{})
	if err != nil || !got.Result.ExactDelivery() || got.Result.FormalDelivery() || got.Result.RepresentationSignature != pkg.SignatureAbsent {
		t.Fatalf("%+v %v", got.Result, err)
	}
}

func TestPlanVersionDeliveryRejectsUnverifiedInput(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	object := func(s *memorySource) string {
		for p := range s.data {
			if strings.HasPrefix(p, ".packtell/objects/") {
				return p
			}
		}
		t.Fatal("no object")
		return ""
	}
	cases := map[string]struct {
		edit    func(*memorySource) *memorySource
		request pkg.VersionDeliveryRequest
		code    pkg.ReasonCode
	}{
		"missing object":     {func(s *memorySource) *memorySource { s.remove(object(s)); return s }, pkg.VersionDeliveryRequest{VersionID: vdV3}, pkg.ReasonMissingObject},
		"corrupt object":     {func(s *memorySource) *memorySource { p := object(s); s.setFile(p, bytes.ToUpper(s.data[p])); return s }, pkg.VersionDeliveryRequest{VersionID: vdV3}, pkg.ReasonObjectHashMismatch},
		"absent signature":   {nil, pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{"019b0000-0000-7000-8000-000000000399"}}, pkg.ReasonInvalidSchema},
		"duplicate selected": {nil, pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig, vdSig}}, pkg.ReasonInvalidSchema},
		"bad signature": {func(s *memorySource) *memorySource {
			p := ".packtell/verification/versions/" + string(vdV3) + "/" + string(vdSig) + ".json"
			var e map[string]any
			_ = json.Unmarshal(s.data[p], &e)
			e["signed_at"] = "2026-12-01T04:00:00.000001+00:00"
			s.setFile(p, jsonBytes(t, e))
			return s
		}, pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig}}, pkg.ReasonBadSignature},
		"absent version": {nil, pkg.VersionDeliveryRequest{VersionID: vdV1}, pkg.ReasonInvalidSchema},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := scopedVersionSource(t, "vd-single-version-v3")
			if c.edit != nil {
				s = c.edit(s)
			}
			c.request.At, c.request.Entropy, c.request.HostCommitted = vdCreatedAt, vdEntropy(), true
			plan, err := pkg.PlanVersionDelivery(ctx, s, c.request, l, pkg.CompleteSupport())
			requireCode(t, err, c.code)
			if len(plan.Entries()) != 0 || s.closes != 1 {
				t.Fatal("failed planning leaked a plan or observation", s.closes)
			}
		})
	}
	// Invalid sealed context is never delivered (it would read back INVALID).
	s := &memorySource{data: map[string][]byte{}}
	for _, e := range vdTree(t, "vd-complete-sealed-context-invalid").entries {
		if e.Kind == "file" {
			s.addFile(e.Path, vdTree(t, "vd-complete-sealed-context-invalid").data[e.Path])
		}
	}
	_, err := pkg.PlanVersionDelivery(ctx, s, pkg.VersionDeliveryRequest{VersionID: vdV1, At: vdCreatedAt}, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonInvalidMetadata)
	// Payload bytes are re-hashed when written: later object damage fails the codec.
	s = scopedVersionSource(t, "vd-single-version-v3")
	plan := planDelivery(t, s, pkg.VersionDeliveryRequest{VersionID: vdV3})
	p := object(s)
	s.setFile(p, bytes.ToUpper(s.data[p]))
	var artifact bytes.Buffer
	_, err = pkg.WriteZIP(ctx, plan.Source(), &artifact, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store}, l, pkg.VersionDeliverySupport())
	requireCode(t, err, pkg.ReasonObjectHashMismatch)
}

func TestPlanVersionDeliveryFromCompletePackage(t *testing.T) {
	ctx := context.Background()
	source := vdTree(t, "vd-complete-one-version")
	plan := signDelivery(t, planDelivery(t, source, pkg.VersionDeliveryRequest{VersionID: vdV1}))
	for _, p := range source.opens {
		if strings.HasPrefix(p, ".packtell/metadata/") || strings.HasPrefix(p, ".packtell/history/") || strings.HasPrefix(p, ".packtell/evidence/") {
			t.Fatal("planning opened portable memory, history or evidence", p)
		}
	}
	_, data := readPlanTree(t, plan)
	single := vdTree(t, "vd-single-version-v1")
	for p, b := range single.data {
		if !strings.HasPrefix(p, vdExt) && !bytes.Equal(data[p], b) {
			t.Fatalf("%s differs from vd-single-version-v1", p)
		}
	}
	got, err := pkg.VerifyVersionDelivery(ctx, plan.Source(), conformancePolicy(), pkg.VerificationOptions{})
	if err != nil || !got.Result.FormalDelivery() {
		t.Fatalf("%+v %v", got.Result, err)
	}
}

func TestSignVersionDeliveryNeverFallsBack(t *testing.T) {
	ctx := context.Background()
	plan := planDelivery(t, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3})
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	for name, c := range map[string]struct {
		edit  func(*selectedTestSigner, *pkg.SignVersionDeliveryRequest)
		code  pkg.ReasonCode
		cause error
		signs int
	}{
		"profile key changed": {func(s *selectedTestSigner, _ *pkg.SignVersionDeliveryRequest) {
			s.profile.PublicKey = other.Public().(ed25519.PublicKey)
		}, pkg.ReasonBadSignature, nil, 0},
		"wrong response":    {func(s *selectedTestSigner, _ *pkg.SignVersionDeliveryRequest) { s.alterResponse = true }, pkg.ReasonBadSignature, nil, 1},
		"other private key": {func(s *selectedTestSigner, _ *pkg.SignVersionDeliveryRequest) { s.private = other }, pkg.ReasonBadSignature, nil, 1},
		"signer failure": {func(s *selectedTestSigner, _ *pkg.SignVersionDeliveryRequest) {
			s.failSign = errors.New("offline keyring locked")
		}, "", errors.New("offline keyring locked"), 1},
		"local with official pins": {func(_ *selectedTestSigner, r *pkg.SignVersionDeliveryRequest) { r.OfficialEnvironment = "test" }, pkg.ReasonInvalidSchema, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			signer, request := selectedSigner(t), deliverySignRequest(t)
			c.edit(signer, &request)
			signed, envelope, err := pkg.SignVersionDelivery(ctx, plan, signer, request)
			if c.cause != nil {
				if err == nil || err.Error() != c.cause.Error() {
					t.Fatal(err)
				}
			} else {
				requireCode(t, err, c.code)
			}
			if signer.signCalls != c.signs || len(signed.Entries()) != 0 || envelope.Signature != "" || len(plan.RepresentationSignatures()) != 0 {
				t.Fatal("failed signing produced output or retried", signer.signCalls)
			}
		})
	}
}

func TestSaveAsMineFromSingleVersionSource(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	source := vdTree(t, "vd-single-version-v3")
	plan, err := pkg.PlanMaterializeVersion(ctx, source, vdV3, l, pkg.VersionDeliverySupport())
	if err != nil || plan.Source != pkg.RepresentationSingleVersion || plan.VersionID != vdV3 {
		t.Fatal(plan, err)
	}
	var out memoryPayload
	if err = pkg.MaterializeVersionPayload(ctx, source, vdV3, &out, l, pkg.VersionDeliverySupport()); err != nil {
		t.Fatal(err)
	}
	for _, e := range plan.Entries {
		if e.Kind == "file" && (e.SourcePath != e.Path || !bytes.Equal(out.files[e.Path].Bytes(), source.data[e.Path])) {
			t.Fatal("materialized bytes differ", e.Path)
		}
	}
	if !slices.Contains(out.dirs, "Empty") || !slices.Contains(out.dirs, "docs") || len(out.files) != 3 {
		t.Fatal(out.dirs, len(out.files))
	}
	_, err = pkg.PlanMaterializeVersion(ctx, source, vdV3, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonUnknownRequiredCapability)
	_, err = pkg.PlanMaterializeVersion(ctx, source, vdV1, l, pkg.VersionDeliverySupport())
	requireCode(t, err, pkg.ReasonMissingParent)
	for id, code := range map[string]pkg.ReasonCode{"vd-payload-tampered": pkg.ReasonObjectHashMismatch, "vd-payload-missing-file": pkg.ReasonMissingObject, "vd-payload-extra-file": pkg.ReasonVersionPayloadMismatch, "vd-representation-signature-invalid": pkg.ReasonBadSignature, "vd-wrong-subject-digest": pkg.ReasonRepresentationBinding} {
		target := vdV3
		if id == "vd-representation-signature-invalid" {
			target = vdV1
		}
		_, err = pkg.PlanMaterializeVersion(ctx, vdTree(t, id), target, l, pkg.VersionDeliverySupport())
		requireCode(t, err, code)
	}
	full, err := pkg.PlanMaterializeVersion(ctx, vdTree(t, "vd-complete-one-version"), vdV1, l, pkg.VersionDeliverySupport())
	if err != nil || full.Source != pkg.RepresentationCompletePackage || !strings.HasPrefix(full.Entries[0].SourcePath, ".packtell/objects/sha256/") {
		t.Fatal(full, err)
	}
}

func TestFullHistoryOperationsRejectSingleVersionInput(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	source := vdTree(t, "vd-single-version-v3")
	if _, err := pkg.ReadHistory(ctx, source, l, pkg.VersionDeliverySupport()); !errors.Is(err, pkg.ErrVersionDeliveryInput) {
		t.Fatal(err)
	}
	_, err := pkg.ReadHistory(ctx, source, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonUnknownRequiredCapability)
	if _, err = pkg.PlanExport(ctx, source, l, pkg.VersionDeliverySupport(), testTransferOptions()); !errors.Is(err, pkg.ErrVersionDeliveryInput) {
		t.Fatal(err)
	}
	if _, err = pkg.ReadVersionDelivery(ctx, vdTree(t, "vd-complete-one-version"), l, pkg.CompleteSupport()); !errors.Is(err, pkg.ErrNotVersionDelivery) {
		t.Fatal(err)
	}
}

// A delivery-capable Verifier changes no base dimension or reason code of
// the base-pin suite; it only adds representation=COMPLETE_PACKAGE and the
// sealed_context dimension.
func TestDeliveryCapableVerifierKeepsBaseResults(t *testing.T) {
	raw, err := fs.ReadFile(conformance.Assets(), "conformance/manifest.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct{ Fixtures []struct{ ID string } }
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Fixtures = slices.DeleteFunc(manifest.Fixtures, func(row struct{ ID string }) bool { return !isBaseSuiteFixture(row.ID) })
	if len(manifest.Fixtures) != 45 {
		t.Fatal("unexpected base inventory", len(manifest.Fixtures))
	}
	for _, row := range manifest.Fixtures {
		t.Run(row.ID, func(t *testing.T) {
			b, err := fs.ReadFile(conformance.Assets(), "fixtures/"+row.ID+".json")
			if err != nil {
				t.Fatal(err)
			}
			var f struct{ Input struct{ Kind string } }
			if err = json.Unmarshal(b, &f); err != nil {
				t.Fatal(err)
			}
			verify := func(support pkg.CapabilitySupport) pkg.Result {
				var source pkg.SnapshotSource = treeFixture(t, row.ID)
				if f.Input.Kind == "zip" {
					b, _ := zipFixture(t, row.ID)
					source = zipSource(t, b, conformancePolicy())
				}
				got, _ := pkg.Verify(context.Background(), source, conformancePolicy(), pkg.VerificationOptions{Support: support})
				return got.Result
			}
			legacy, capable := verify(pkg.CompleteSupport()), verify(pkg.VersionDeliverySupport())
			if capable.Representation == pkg.RepresentationSingleVersion || capable.VersionPayload != pkg.PayloadNotChecked || capable.RepresentationSignature != pkg.SignatureNotChecked || capable.RepresentationIdentity != pkg.IdentityUnknown {
				t.Fatal(capable)
			}
			if capable.Structure == pkg.StructureValid && (capable.Representation != pkg.RepresentationCompletePackage || capable.SealedContext != pkg.SealedContextAbsent) {
				t.Fatal(capable)
			}
			capable.Representation, capable.SealedContext = legacy.Representation, legacy.SealedContext
			if b1, b2 := jsonBytes(t, legacy), jsonBytes(t, capable); !bytes.Equal(b1, b2) {
				t.Fatalf("base result changed:\n%s\n%s", b1, b2)
			}
		})
	}
}

func TestVersionDeliveryTrustFailureAndSealedContextItems(t *testing.T) {
	ctx := context.Background()
	failure := errors.New("Host trust policy unavailable")
	policy := trustFunc(func(context.Context, pkg.TrustRequest) (bool, error) { return false, failure })
	got, err := pkg.VerifyVersionDelivery(ctx, vdTree(t, "vd-single-version-v3"), conformancePolicy(), pkg.VerificationOptions{Trust: policy})
	if !errors.Is(err, failure) || got.Result.Structure != pkg.StructureValid || got.Result.VersionPayload != pkg.PayloadExact || got.Result.Signature != pkg.SignatureNotChecked || got.Result.RepresentationSignature != pkg.SignatureNotChecked || got.Result.RepresentationIdentity != pkg.IdentityUnknown || slices.Contains(got.Result.ReasonCodes, pkg.ReasonOK) || got.Result.ExactDelivery() {
		t.Fatalf("trust failure was misreported: %+v %v", got.Result, err)
	}
	// Representation trust never extends to a VersionSignature purpose.
	purposes := []string{}
	record := trustFunc(func(_ context.Context, r pkg.TrustRequest) (bool, error) {
		purposes = append(purposes, r.Purpose)
		return r.Purpose == pkg.VersionDeliverySignatureDomain, nil
	})
	got, err = pkg.VerifyVersionDelivery(ctx, vdTree(t, "vd-same-key-version-pinned"), conformancePolicy(), pkg.VerificationOptions{Trust: record})
	if err != nil || got.Result.Identity != pkg.IdentityUntrusted || got.Result.RepresentationIdentity != pkg.IdentityTrusted || !slices.Contains(purposes, pkg.VersionSignatureDomain) || got.Scope.Kind != pkg.ScopeVersionScoped || !slices.Equal(got.Scope.Versions, []pkg.VersionID{vdV3}) {
		t.Fatalf("%+v %v %v", got.Result, purposes, got.Scope)
	}
	full, err := pkg.VerifyVersionDelivery(ctx, vdTree(t, "vd-complete-sealed-context-valid"), conformancePolicy(), pkg.VerificationOptions{})
	if err != nil || full.Result.Representation != pkg.RepresentationCompletePackage || full.Result.HistoryCompleteness != pkg.HistoryFull || !slices.Equal(full.SealedContexts, []pkg.VersionSealedContext{{VersionID: vdV1, State: pkg.SealedContextValid}}) || full.Delivery != nil || full.Scope.Kind != pkg.ScopeComplete {
		t.Fatalf("%+v %v %v", full.Result, full.SealedContexts, err)
	}
}

func TestVersionDeliveryTreeAndDeclarationNegatives(t *testing.T) {
	format := func(edit func(map[string]any)) func(*memorySource) {
		return func(s *memorySource) {
			var f map[string]any
			if err := json.Unmarshal(s.data[".packtell/format.json"], &f); err != nil {
				t.Fatal(err)
			}
			edit(f)
			s.setFile(".packtell/format.json", jsonBytes(t, f))
		}
	}
	for name, c := range map[string]struct {
		edit   func(*memorySource)
		code   pkg.ReasonCode
		single bool
	}{
		"unborn HEAD":    {func(s *memorySource) { s.setFile(".packtell/HEAD", []byte("unborn\n")) }, pkg.ReasonInvalidRepresentation, true},
		"malformed HEAD": {func(s *memorySource) { s.setFile(".packtell/HEAD", []byte(string(vdV3)+"\r\n")) }, pkg.ReasonInvalidHEAD, true},
		"other namespace": {func(s *memorySource) {
			s.addFile(".packtell/extensions/org.example.other/data.bin", []byte("x"))
		}, pkg.ReasonInvalidRepresentation, true},
		"evidence":              {func(s *memorySource) { s.addFile(".packtell/evidence/objects/x.json", []byte("{}")) }, pkg.ReasonInvalidRepresentation, true},
		"representation absent": {func(s *memorySource) { s.remove(vdExt + "representation.json") }, pkg.ReasonInvalidRepresentation, true},
		"undeclared signing": {format(func(f map[string]any) {
			f["optional_capabilities"] = []any{pkg.CapabilityDeliveryEvidence}
		}), pkg.ReasonInvalidRepresentation, true},
		"missing frozen capability": {format(func(f map[string]any) {
			f["required_capabilities"] = []any{pkg.CapabilityContentSHA256, pkg.CapabilityLinearHistory, pkg.CapabilityVersionDelivery}
		}), pkg.ReasonInvalidRepresentation, true},
		"namespace bound elsewhere": {format(func(f map[string]any) {
			f["extensions"] = []any{map[string]any{"namespace": pkg.VersionDeliveryNamespace, "required_capability": nil}}
		}), pkg.ReasonInvalidRepresentation, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := vdTree(t, "vd-single-version-v3")
			c.edit(s)
			got, err := pkg.VerifyVersionDelivery(context.Background(), s, conformancePolicy(), pkg.VerificationOptions{})
			requireCode(t, err, c.code)
			wantRepresentation, wantHistory := pkg.RepresentationNotChecked, pkg.HistoryInvalid
			if c.single {
				wantRepresentation, wantHistory = pkg.RepresentationSingleVersion, pkg.HistoryNotApplicable
			}
			if got.Result.Structure != pkg.StructureInvalid || got.Result.Representation != wantRepresentation || got.Result.HistoryCompleteness != wantHistory || got.Result.VersionPayload != pkg.PayloadNotChecked || got.Result.CommittedIntegrity != pkg.IntegrityNotChecked || got.Result.ExactDelivery() {
				t.Fatalf("%+v", got.Result)
			}
		})
	}
	// A nested .packtell below the root is ordinary payload (PKG-VDELIV-023).
	s := vdTree(t, "vd-single-version-v3")
	s.addFile("docs/.packtell/format.json", []byte("{}"))
	got, err := pkg.VerifyVersionDelivery(context.Background(), s, conformancePolicy(), pkg.VerificationOptions{})
	if err != nil || got.Result.Structure != pkg.StructureValid || got.Result.VersionPayload != pkg.PayloadMismatch || !slices.Contains(got.Delivery.Payload.Extra, "docs/.packtell/format.json") {
		t.Fatalf("%+v %v", got.Result, err)
	}
}

// PKG-VDELIV-001/080: only a committed Version (on the HEAD chain) is
// delivered; a detached Version directory is never planned.
func TestPlanVersionDeliveryRequiresCommittedTarget(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	detached := treeFixture(t, "detached-version")
	request := pkg.VersionDeliveryRequest{VersionID: "019a0000-0000-7000-8000-000000000005", At: vdCreatedAt, Entropy: vdEntropy(), HostCommitted: true}
	plan, err := pkg.PlanVersionDelivery(ctx, detached, request, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonNonLinearHistory)
	if len(plan.Entries()) != 0 || detached.closes != 1 {
		t.Fatal("detached Version was planned", detached.closes)
	}
	for _, p := range detached.opens {
		if strings.HasPrefix(p, ".packtell/objects/") {
			t.Fatal("lineage check read an object", p)
		}
	}
	// A HEAD-bearing observation whose history is valid but lacks the target.
	request.VersionID = vdV3
	_, err = pkg.PlanVersionDelivery(ctx, vdTree(t, "vd-complete-one-version"), request, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonMissingParent)
	// A scoped observation without HEAD needs the Host's commitment witness.
	request.HostCommitted = false
	_, err = pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), request, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonInvalidSchema)
	// A representation is never a planning source.
	request.HostCommitted = true
	if _, err = pkg.PlanVersionDelivery(ctx, vdTree(t, "vd-single-version-v3"), request, l, pkg.CompleteSupport()); !errors.Is(err, pkg.ErrVersionDeliveryInput) {
		t.Fatal(err)
	}
	// An earlier committed Version of a full history is plannable.
	history := treeFixture(t, "complete-history")
	h, err := pkg.ReadHistory(ctx, history, l, pkg.CompleteSupport())
	if err != nil || len(h.Versions) < 2 {
		t.Fatal(err)
	}
	request.VersionID = h.Versions[0].Version.VersionID
	if _, err = pkg.PlanVersionDelivery(ctx, treeFixture(t, "complete-history"), request, l, pkg.CompleteSupport()); err != nil {
		t.Fatal(err)
	}
}

// Without objects/, every base Root defect keeps reporting INVALID_SCHEMA
// exactly as before; lineage is added only for an otherwise complete Root.
func TestAbsentObjectStoreKeepsBaseReason(t *testing.T) {
	for name, edit := range map[string]func(*memorySource){
		"no objects":          func(*memorySource) {},
		"malformed HEAD":      func(s *memorySource) { s.setFile(".packtell/HEAD", []byte("bad\n")) },
		"absent HEAD Version": func(s *memorySource) { s.setFile(".packtell/HEAD", []byte("019a0000-0000-7000-8000-0000000000ff\n")) },
		"bad package.json":    func(s *memorySource) { s.setFile(".packtell/package.json", []byte(`{"schema":"x"}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			s := treeFixture(t, "minimal-valid")
			for _, e := range slices.Clone(s.entries) {
				if strings.HasPrefix(e.Path, ".packtell/objects") {
					s.remove(strings.TrimSuffix(e.Path, "/"))
				}
			}
			edit(s)
			for _, support := range []pkg.CapabilitySupport{pkg.CompleteSupport(), pkg.VersionDeliverySupport()} {
				got, err := pkg.Verify(context.Background(), s, conformancePolicy(), pkg.VerificationOptions{Support: support})
				requireCode(t, err, pkg.ReasonInvalidSchema)
				if got.Result.Structure != pkg.StructureInvalid || !slices.Equal(got.Result.ReasonCodes, []pkg.ReasonCode{pkg.ReasonInvalidSchema}) {
					t.Fatalf("%+v", got.Result)
				}
				if _, err = pkg.ReadHistory(context.Background(), s, conformancePolicy(), support); err == nil || err.Error() != "INVALID_SCHEMA: missing Core control directory" {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestPinnedTrustIsPurposeBound(t *testing.T) {
	ctx := context.Background()
	key := vectorPrivate(t).Public().(ed25519.PublicKey)
	fingerprint := pkg.ContentIDForBytes(key)
	if _, err := pkg.PinnedTrust(pkg.TrustPin{Fingerprint: fingerprint}); err == nil {
		t.Fatal("pin without purpose accepted")
	}
	if _, err := pkg.PinnedTrust(pkg.VersionSignatureTrustPin("sha256:bad")); err == nil {
		t.Fatal("malformed fingerprint accepted")
	}
	trust, err := pkg.PinnedTrust(pkg.VersionSignatureTrustPin(fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	for purpose, want := range map[string]bool{pkg.VersionSignatureDomain: true, pkg.VersionDeliverySignatureDomain: false, "": false} {
		if got, err := trust.Trusted(ctx, pkg.TrustRequest{Purpose: purpose, PublicKey: key}); err != nil || got != want {
			t.Fatal(purpose, got, err)
		}
	}
	got, err := pkg.VerifyVersionDelivery(ctx, vdTree(t, "vd-same-key-version-pinned"), conformancePolicy(), pkg.VerificationOptions{Trust: trust})
	if err != nil || got.Result.Identity != pkg.IdentityTrusted || got.Result.RepresentationIdentity != pkg.IdentityUntrusted {
		t.Fatalf("%+v %v", got.Result, err)
	}
}
