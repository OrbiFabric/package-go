// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	pkg "github.com/orbifabric/package-go"
)

const vdAttachment = vdExt + "attachment.json"

func writeDeliveryZIP(t *testing.T, source pkg.SnapshotSource, options pkg.ZIPOptions) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := pkg.WriteZIP(context.Background(), source, &out, options, conformancePolicy(), pkg.VersionDeliverySupport()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func artifactDigest(t *testing.T, b []byte) pkg.ContentID {
	t.Helper()
	digest, size, err := pkg.ArtifactDigestOf(context.Background(), bytes.NewReader(b), conformancePolicy())
	if err != nil || size != int64(len(b)) {
		t.Fatal(size, err)
	}
	return digest
}

func verifyDeliveryZIP(t *testing.T, b []byte) pkg.Verification {
	t.Helper()
	l := conformancePolicy()
	got, err := pkg.VerifyVersionDelivery(context.Background(), zipSource(t, b, l), l, pkg.VerificationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// withoutAttachment drops the attachment dimension so that every other
// dimension can be compared as a whole.
func withoutAttachment(r pkg.Result) pkg.Result {
	r.Attachment = ""
	r.ReasonCodes = slices.DeleteFunc(slices.Clone(r.ReasonCodes), func(c pkg.ReasonCode) bool { return c == pkg.ReasonInvalidAttachment })
	if len(r.ReasonCodes) == 0 {
		r.ReasonCodes = []pkg.ReasonCode{pkg.ReasonOK}
	}
	return r
}

func planTreeSource(t *testing.T, plan pkg.VersionDeliveryPlan) *memorySource {
	t.Helper()
	entries, data := readPlanTree(t, plan)
	return &memorySource{entries: entries, data: data}
}

func signedSharedPlan(t *testing.T, attachment *pkg.VersionDeliveryAttachmentFacts) pkg.VersionDeliveryPlan {
	t.Helper()
	return signDelivery(t, planDelivery(t, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig}, Attachment: attachment, Shared: true}))
}

// G7: one representation is the stable object reused by many deliveries.
func TestVersionDeliveryReuse(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	plan := signedSharedPlan(t, nil)
	artifact := writeDeliveryZIP(t, plan.Source(), pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6})
	// ① The same ZIP verified repeatedly gives the same result and digest.
	first := verifyDeliveryZIP(t, artifact)
	if !first.Result.FormalDelivery() || first.Result.Signature != pkg.SignatureValid || first.Result.Attachment != pkg.AttachmentAbsent {
		t.Fatalf("%+v", first.Result)
	}
	digest := artifactDigest(t, artifact)
	for range 5 {
		again := verifyDeliveryZIP(t, artifact)
		if !reflect.DeepEqual(again.Result, first.Result) || again.Delivery.Delivery.RepresentationDigest != plan.RepresentationDigest() || artifactDigest(t, artifact) != digest {
			t.Fatalf("repeat verification differs: %+v", again.Result)
		}
	}
	// ② Planning the same Version again allocates a new representation_id and
	// therefore a new representation digest, even at the same time.
	again, err := pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, VersionSignatures: []pkg.SignatureID{vdSig}, At: vdCreatedAt, Entropy: rand.Reader, Shared: true, HostCommitted: true}, l, pkg.CompleteSupport())
	if err != nil {
		t.Fatal(err)
	}
	if again.Descriptor().RepresentationID == plan.Descriptor().RepresentationID || again.RepresentationDigest() == plan.RepresentationDigest() {
		t.Fatal("re-planning reused a representation", again.Descriptor())
	}
	// ③ Other ZIP writings of the same representation: same representation
	// digest and signatures, different artifact digests.
	digests := map[pkg.ContentID]bool{digest: true}
	for _, option := range []pkg.ZIPOptions{
		{DisplayDirectory: "Filing", Method: zip.Store},
		{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: flate.BestSpeed},
		{DisplayDirectory: "Another Folder", Method: zip.Deflate, CompressionLevel: 6},
	} {
		other := writeDeliveryZIP(t, plan.Source(), option)
		d := artifactDigest(t, other)
		if digests[d] {
			t.Fatal("another ZIP writing kept the artifact digest", option)
		}
		digests[d] = true
		got := verifyDeliveryZIP(t, other)
		if !reflect.DeepEqual(got.Result, first.Result) || got.Delivery.Delivery.RepresentationDigest != plan.RepresentationDigest() {
			t.Fatalf("%v: %+v", option, got.Result)
		}
		id, err := pkg.InspectVersionDeliveryZIP(ctx, &testArchiveSource{data: other}, l)
		if err != nil || id.RepresentationID != plan.Descriptor().RepresentationID || id.RepresentationDigest != plan.RepresentationDigest() {
			t.Fatal(id, err)
		}
	}
	// ④ A shared representation never names one recipient or purpose.
	label, purpose, title := "Reviewer A", "review", "Q3 filing"
	for name, facts := range map[string]*pkg.VersionDeliveryAttachmentFacts{
		"recipient_label": {RecipientLabel: &label},
		"purpose":         {Title: &title, Purpose: &purpose},
	} {
		_, err := pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, Attachment: facts, Shared: true, At: vdCreatedAt, Entropy: vdEntropy(), HostCommitted: true}, l, pkg.CompleteSupport())
		requireCode(t, err, pkg.ReasonInvalidSchema)
		if name == "purpose" {
			// Not shared: one recipient's representation may carry both.
			if _, err := pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, Attachment: facts, At: vdCreatedAt, Entropy: vdEntropy(), HostCommitted: true}, l, pkg.CompleteSupport()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if shared := signedSharedPlan(t, &pkg.VersionDeliveryAttachmentFacts{Title: &title}); shared.Attachment() == nil || *shared.Attachment().Title != title {
		t.Fatal("a shared representation may carry a title")
	}
}

// G9: only attachment.json is rewritten; nothing is re-signed.
func TestRewriteVersionDeliveryAttachment(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	title, note := "For the first delivery", "Hello"
	deliveryID := pkg.DeliveryID(memoryID(91))
	profile := &pkg.SenderProfile{ProfileID: pkg.UUID(memoryID(92)), Address: "https://example.test/p/sender", VersionName: "Spring 2026"}
	plan := signedSharedPlan(t, &pkg.VersionDeliveryAttachmentFacts{Title: &title, DeliveryID: &deliveryID, SenderProfile: profile})
	if a := plan.Attachment(); a == nil || a.DeliveryID == nil || *a.DeliveryID != deliveryID || a.SenderProfile == nil || *a.SenderProfile != *profile {
		t.Fatal(plan.Attachment())
	}
	original := writeDeliveryZIP(t, plan.Source(), pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6})
	base := verifyDeliveryZIP(t, original)
	if !base.Result.FormalDelivery() || base.Result.Signature != pkg.SignatureValid || base.Result.Attachment != pkg.AttachmentPresentUnsigned || base.Delivery.Delivery.Attachment.SenderProfile == nil {
		t.Fatalf("%+v", base.Result)
	}
	second, other := pkg.DeliveryID(memoryID(93)), "For the second delivery"
	rewrite := func(source pkg.SnapshotSource, request pkg.VersionDeliveryAttachmentRewrite) (pkg.VersionDeliveryPlan, error) {
		if request.At.IsZero() {
			request.At = vdSignedAt.Add(time.Hour)
		}
		if request.Entropy == nil {
			request.Entropy = rand.Reader
		}
		return pkg.RewriteVersionDeliveryAttachment(ctx, source, request, l, pkg.CompleteSupport())
	}
	rewritten, err := rewrite(zipSource(t, original, l), pkg.VersionDeliveryAttachmentRewrite{Attachment: &pkg.VersionDeliveryAttachmentFacts{Title: &other, Message: &note, DeliveryID: &second, SenderProfile: profile}, Shared: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rewritten.Descriptor(), plan.Descriptor()) || rewritten.RepresentationDigest() != plan.RepresentationDigest() || !reflect.DeepEqual(rewritten.RepresentationSignatures(), plan.RepresentationSignatures()) {
		t.Fatal("rewriting the attachment changed the representation")
	}
	if a := rewritten.Attachment(); a == nil || a.AttachmentID == plan.Attachment().AttachmentID || *a.DeliveryID != second || *a.Title != other {
		t.Fatal(rewritten.Attachment())
	}
	next := writeDeliveryZIP(t, rewritten.Source(), pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6})
	got := verifyDeliveryZIP(t, next)
	if !reflect.DeepEqual(got.Result, base.Result) || got.Delivery.Delivery.RepresentationDigest != plan.RepresentationDigest() || *got.Delivery.Delivery.Attachment.Title != other {
		t.Fatalf("%+v", got.Result)
	}
	if artifactDigest(t, next) == artifactDigest(t, original) {
		t.Fatal("a rewritten attachment kept the artifact digest")
	}
	// Every other file is byte for byte the original.
	_, before := readZIPTree(t, original, l)
	_, after := readZIPTree(t, next, l)
	for p, b := range before {
		if strings.HasSuffix(p, "/attachment.json") {
			continue
		}
		if !bytes.Equal(after[p], b) {
			t.Fatal("rewrite changed", p)
		}
	}
	// A receipt for the first artifact still matches the representation of
	// the second, never its bytes.
	key := vectorPrivate(t)
	d := plan.Descriptor()
	subject, err := pkg.NewVersionDeliveryReceiptSubject(ctx, pkg.VersionDeliveryReceiptFacts{EvidenceID: pkg.EvidenceID(memoryID(94)), PackageID: d.PackageID, VersionID: d.VersionID, RepresentationID: d.RepresentationID, RepresentationDigest: plan.RepresentationDigest(), ArtifactDigest: artifactDigest(t, original), Issuer: "TEST ONLY", DeliveryRef: string(deliveryID), RecipientRef: "recipient-1", CreatedAt: vdSignedAt, ObservedAt: vdSignedAt, Outcome: "received"}, l)
	if err != nil {
		t.Fatal(err)
	}
	_, receipt, err := pkg.SignVersionDeliveryReceipt(ctx, subject, &selectedTestSigner{private: key, profile: pkg.SigningProfile{PublicKey: key.Public().(ed25519.PublicKey)}}, pkg.SignVersionDeliveryReceiptRequest{KeyID: "test-only-key", PublicKey: key.Public().(ed25519.PublicKey)}, l)
	if err != nil {
		t.Fatal(err)
	}
	for artifact, want := range map[string]pkg.ReceiptMatchState{string(original): pkg.ReceiptMatch, string(next): pkg.ReceiptMismatch} {
		r, err := pkg.VerifyVersionDeliveryReceipt(ctx, bytes.NewReader(receipt), &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: []byte(artifact)}}, l, nil)
		if err != nil || r.Result.Receipt != pkg.ReceiptValid || r.Result.ReceiptRepresentation != pkg.ReceiptMatch || r.Result.ReceiptArtifact != want {
			t.Fatalf("%+v %v", r.Result, err)
		}
	}
	// Removing the attachment: ABSENT, every other dimension unchanged.
	removed, err := rewrite(zipSource(t, next, l), pkg.VersionDeliveryAttachmentRewrite{})
	if err != nil || removed.Attachment() != nil {
		t.Fatal(err)
	}
	got = verifyDeliveryZIP(t, writeDeliveryZIP(t, removed.Source(), pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store}))
	if got.Result.Attachment != pkg.AttachmentAbsent || !reflect.DeepEqual(withoutAttachment(got.Result), withoutAttachment(base.Result)) {
		t.Fatalf("%+v", got.Result)
	}
	// A plan or published directory is an equally good source.
	if _, err = rewrite(rewritten.Source(), pkg.VersionDeliveryAttachmentRewrite{}); err != nil {
		t.Fatal(err)
	}
	// An INVALID attachment in the source is simply replaced.
	broken := planTreeSource(t, plan)
	broken.setFile(vdAttachment, []byte("{"))
	if v, err := pkg.VerifyVersionDelivery(ctx, broken, l, pkg.VerificationOptions{}); err != nil || v.Result.Attachment != pkg.AttachmentInvalid {
		t.Fatal(v.Result, err)
	}
	fixed, err := rewrite(broken, pkg.VersionDeliveryAttachmentRewrite{Attachment: &pkg.VersionDeliveryAttachmentFacts{Title: &other}})
	if err != nil {
		t.Fatal(err)
	}
	if got = verifyDeliveryZIP(t, writeDeliveryZIP(t, fixed.Source(), pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store})); !reflect.DeepEqual(got.Result, base.Result) {
		t.Fatalf("%+v", got.Result)
	}
	// The Shared guard and the attachment schema apply to rewrites too.
	label := "Reviewer A"
	_, err = rewrite(zipSource(t, original, l), pkg.VersionDeliveryAttachmentRewrite{Attachment: &pkg.VersionDeliveryAttachmentFacts{RecipientLabel: &label}, Shared: true})
	requireCode(t, err, pkg.ReasonInvalidSchema)
	if _, err = rewrite(zipSource(t, original, l), pkg.VersionDeliveryAttachmentRewrite{Attachment: &pkg.VersionDeliveryAttachmentFacts{RecipientLabel: &label}}); err != nil {
		t.Fatal(err)
	}
	_, err = rewrite(zipSource(t, original, l), pkg.VersionDeliveryAttachmentRewrite{Attachment: &pkg.VersionDeliveryAttachmentFacts{SenderProfile: &pkg.SenderProfile{ProfileID: profile.ProfileID, Address: "http://example.test/p", VersionName: "v"}}})
	requireCode(t, err, pkg.ReasonInvalidSchema)
	// Only an exact representation is rewritten: tampered payload, a bad
	// signature or a full-history Package are refused.
	for _, fixture := range []string{"vd-payload-tampered", "vd-representation-signature-invalid", "vd-payload-extra-file"} {
		if _, err := rewrite(vdTree(t, fixture), pkg.VersionDeliveryAttachmentRewrite{}); err == nil {
			t.Fatal(fixture, "rewritten")
		}
	}
	if _, err = rewrite(treeFixture(t, "minimal-valid"), pkg.VersionDeliveryAttachmentRewrite{}); !errors.Is(err, pkg.ErrNotVersionDelivery) {
		t.Fatal(err)
	}
	// Payload bytes are re-hashed when the rewritten plan is written.
	swapped := planTreeSource(t, plan)
	lazy, err := rewrite(swapped, pkg.VersionDeliveryAttachmentRewrite{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range swapped.entries {
		if e.Kind == "file" && !strings.HasPrefix(e.Path, ".packtell/") && e.Size > 0 {
			b := bytes.Clone(swapped.data[e.Path])
			b[0] ^= 1
			swapped.data[e.Path] = b
			break
		}
	}
	var sink bytes.Buffer
	if _, err = pkg.WriteZIP(ctx, lazy.Source(), &sink, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store}, l, pkg.VersionDeliverySupport()); err == nil {
		t.Fatal("changed payload bytes were written")
	}
}

// G9: an unsigned attachment that is added, changed, malformed or reuses a
// signature identity never changes another dimension.
func TestUnsignedAttachmentNeverChangesOtherDimensions(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	plan := signedSharedPlan(t, nil)
	verify := func(s *memorySource) pkg.Verification {
		t.Helper()
		got, err := pkg.VerifyVersionDelivery(ctx, s, l, pkg.VerificationOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base := verify(planTreeSource(t, plan))
	if !base.Result.FormalDelivery() || base.Result.Attachment != pkg.AttachmentAbsent || base.Result.Signature != pkg.SignatureValid {
		t.Fatalf("%+v", base.Result)
	}
	signatureID := string(plan.RepresentationSignatures()[0].SignatureID)
	attachment := func(fields string) []byte {
		return []byte(`{"attachment_id":"` + signatureID + `","created_at":"2026-12-01T05:00:00.000000+00:00",` + fields + `"schema":"orbifabric.package.version-delivery-attachment.v1"}`)
	}
	for name, c := range map[string]struct {
		b    []byte
		want pkg.AttachmentState
	}{
		"signature identity reused": {attachment(`"title":"x",`), pkg.AttachmentPresentUnsigned},
		"sender profile":            {attachment(`"sender_profile":{"address":"https://example.test/p","profile_id":"` + string(memoryID(5)) + `","version_name":"v1"},`), pkg.AttachmentPresentUnsigned},
		"not JSON":                  {[]byte("{"), pkg.AttachmentInvalid},
		"formatting only":           {append(attachment(""), '\n'), pkg.AttachmentPresentUnsigned},
		"forbidden digest field":    {attachment(`"attachment_digest":"` + string(pkg.ContentIDForBytes(nil)) + `",`), pkg.AttachmentInvalid},
		"insecure profile":          {attachment(`"sender_profile":{"address":"http://example.test/p","profile_id":"` + string(memoryID(5)) + `","version_name":"v1"},`), pkg.AttachmentInvalid},
		"profile with query":        {attachment(`"sender_profile":{"address":"https://example.test/p?x=1","profile_id":"` + string(memoryID(5)) + `","version_name":"v1"},`), pkg.AttachmentInvalid},
		"empty version name":        {attachment(`"sender_profile":{"address":"https://example.test/p","profile_id":"` + string(memoryID(5)) + `","version_name":""},`), pkg.AttachmentInvalid},
		"bad delivery_id":           {attachment(`"delivery_id":"42",`), pkg.AttachmentInvalid},
		"too large":                 {bytes.Repeat([]byte(" "), int(l.MaxJSONBytes)+1), pkg.AttachmentInvalid},
	} {
		s := planTreeSource(t, plan)
		s.addFile(vdAttachment, c.b)
		got := verify(s)
		if got.Result.Attachment != c.want || slices.Contains(got.Result.ReasonCodes, pkg.ReasonInvalidAttachment) != (c.want == pkg.AttachmentInvalid) {
			t.Fatalf("%s: %+v", name, got.Result)
		}
		if !reflect.DeepEqual(withoutAttachment(got.Result), withoutAttachment(base.Result)) || got.Delivery.Delivery.RepresentationDigest != base.Delivery.Delivery.RepresentationDigest || len(got.Delivery.RepresentationSignatures.Items) != 1 {
			t.Fatalf("%s changed another dimension: %+v", name, got.Result)
		}
		if (got.Delivery.Delivery.Attachment != nil) != (c.want == pkg.AttachmentPresentUnsigned) {
			t.Fatal(name, got.Delivery.Delivery.Attachment)
		}
	}
}

// Planning carries delivery_id and sender_profile and rejects an invalid profile.
func TestPlanVersionDeliverySenderProfile(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	id := pkg.UUID(memoryID(5))
	plan := func(p pkg.SenderProfile) error {
		_, err := pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, Attachment: &pkg.VersionDeliveryAttachmentFacts{SenderProfile: &p}, At: vdCreatedAt, Entropy: vdEntropy(), HostCommitted: true}, l, pkg.CompleteSupport())
		return err
	}
	// U+0085 is outside the ECMA-262 \s class of the schema pattern.
	for _, address := range []string{"https://example.test", "https://example.test/", "https://example.test/p/a@b", "https://例え.test/路径", "https://example.test/p\u0085q"} {
		if err := plan(pkg.SenderProfile{ProfileID: id, Address: address, VersionName: strings.Repeat("名", 64)}); err != nil {
			t.Fatal(address, err)
		}
	}
	for name, p := range map[string]pkg.SenderProfile{
		"http":           {ProfileID: id, Address: "http://example.test/p", VersionName: "v"},
		"upper scheme":   {ProfileID: id, Address: "HTTPS://example.test/p", VersionName: "v"},
		"userinfo":       {ProfileID: id, Address: "https://user@example.test/p", VersionName: "v"},
		"query":          {ProfileID: id, Address: "https://example.test/p?q", VersionName: "v"},
		"fragment":       {ProfileID: id, Address: "https://example.test/p#f", VersionName: "v"},
		"space":          {ProfileID: id, Address: "https://example.test/p q", VersionName: "v"},
		"nbsp":           {ProfileID: id, Address: "https://example.test/p\u00a0q", VersionName: "v"},
		"ideographic":    {ProfileID: id, Address: "https://example.test/p\u3000q", VersionName: "v"},
		"line separator": {ProfileID: id, Address: "https://example.test/p\u2028q", VersionName: "v"},
		"BOM":            {ProfileID: id, Address: "https://example.test/p\ufeffq", VersionName: "v"},
		"vertical tab":   {ProfileID: id, Address: "https://exa\vmple.test/p", VersionName: "v"},
		"backslash":      {ProfileID: id, Address: "https://example.test\\p", VersionName: "v"},
		"no host":        {ProfileID: id, Address: "https:///p", VersionName: "v"},
		"too long":       {ProfileID: id, Address: "https://example.test/" + strings.Repeat("a", 2028), VersionName: "v"},
		"no name":        {ProfileID: id, Address: "https://example.test/p"},
		"long name":      {ProfileID: id, Address: "https://example.test/p", VersionName: strings.Repeat("名", 65)},
		"not UUIDv7":     {ProfileID: "00000000-0000-4000-8000-000000000000", Address: "https://example.test/p", VersionName: "v"},
		"missing id":     {Address: "https://example.test/p", VersionName: "v"},
	} {
		t.Run(name, func(t *testing.T) { requireCode(t, plan(p), pkg.ReasonInvalidSchema) })
	}
	bad := pkg.DeliveryID("not-a-uuid")
	_, err := pkg.PlanVersionDelivery(ctx, scopedVersionSource(t, "vd-single-version-v3"), pkg.VersionDeliveryRequest{VersionID: vdV3, Attachment: &pkg.VersionDeliveryAttachmentFacts{DeliveryID: &bad}, At: vdCreatedAt, Entropy: vdEntropy(), HostCommitted: true}, l, pkg.CompleteSupport())
	requireCode(t, err, pkg.ReasonInvalidSchema)
}
