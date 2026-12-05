// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	pkg "github.com/orbifabric/package-go"
)

const (
	cdDelivery30 = pkg.DeliveryID("019a0000-0000-7000-8000-00000000001e")
	cdDelivery31 = pkg.DeliveryID("019a0000-0000-7000-8000-00000000001f")
)

var cdRewriteAt = time.Date(2026, 12, 5, 8, 30, 0, 123456789, time.UTC)

func cdDeliveryPath(id pkg.DeliveryID) string {
	return ".packtell/evidence/deliveries/" + string(id) + "/delivery.json"
}

// cdTwoVersionSource extends multi-delivery (V2 with Deliveries 30 and 31) by
// a signed V3 and one offline Delivery of V3, as Packtell embeds it.
func cdTwoVersionSource(t *testing.T) (*memorySource, pkg.Delivery) {
	t.Helper()
	ctx := context.Background()
	l := pkg.DefaultLimits()
	s := treeFixture(t, "multi-delivery")
	s.setFile("hello.txt", []byte("second\n"))
	v, err := pkg.Commit(ctx, newCommitHost(s), request(headOf(t, s)), l, supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	signing := signRequest(t)
	signing.VersionID = v.Version.VersionID
	signature, err := pkg.CreateVersionSignature(ctx, s, selectedSigner(t), signing, l, supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	s.addFile(sigPath(signature), jsonBytes(t, signature))
	channel, title := "offline", "First delivery"
	d, err := pkg.CreateDelivery(ctx, s, pkg.DeliveryRequest{VersionID: v.Version.VersionID, At: testTime, SignatureIDs: []pkg.SignatureID{signature.SignatureID}, Channel: &channel, Title: &title}, l, supportAllVocabulary(), factPolicyFunc(approveFacts))
	if err != nil {
		t.Fatal(err)
	}
	s.addFile(cdDeliveryPath(d.DeliveryID), jsonBytes(t, d))
	return s, d
}

func cdWriteZIP(t *testing.T, source pkg.SnapshotSource) ([]byte, pkg.ZIPWriteResult) {
	t.Helper()
	var out bytes.Buffer
	written, err := pkg.WriteZIP(context.Background(), source, &out, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Deflate, CompressionLevel: 6}, conformancePolicy(), pkg.CompleteSupport())
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), written
}

func cdVerify(t *testing.T, source pkg.SnapshotSource) pkg.Verification {
	t.Helper()
	got, err := pkg.Verify(context.Background(), source, conformancePolicy(), pkg.VerificationOptions{Support: pkg.CompleteSupport(), ProveCompleteness: true})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func cdRewrite(source pkg.SnapshotSource, request pkg.CompleteDeliveryRewrite) (pkg.CompleteDeliveryRewritePlan, error) {
	if request.At.IsZero() {
		request.At = cdRewriteAt
	}
	if request.Entropy == nil {
		request.Entropy = rand.Reader
	}
	return pkg.RewriteCompleteDelivery(context.Background(), source, request, conformancePolicy(), pkg.CompleteSupport())
}

func cdDeliveries(v pkg.Verification) map[pkg.DeliveryID]pkg.DeliveryItem {
	out := map[pkg.DeliveryID]pkg.DeliveryItem{}
	for _, item := range v.Evidence.Deliveries {
		out[item.Delivery.DeliveryID] = item
	}
	return out
}

// X01C: only the replaced delivery.json changes; signed data and every other
// file are reused byte for byte, in a new container.
func TestRewriteCompleteDelivery(t *testing.T) {
	ctx := context.Background()
	l := conformancePolicy()
	source, old := cdTwoVersionSource(t)
	original, _ := cdWriteZIP(t, source)
	kept := bytes.Clone(original)
	base := cdVerify(t, zipSource(t, original, l))
	if base.Result.Signature != pkg.SignatureValid || base.Result.HistoryCompleteness != pkg.HistoryFull || len(base.Evidence.Deliveries) != 3 {
		t.Fatalf("%+v", base.Result)
	}
	title, message := "Second delivery", "Hello again"
	profile := &pkg.SenderProfile{ProfileID: pkg.UUID(memoryID(92)), Address: "https://example.test/p/sender", VersionName: "Spring 2026"}
	plan, err := cdRewrite(zipSource(t, original, l), pkg.CompleteDeliveryRewrite{Replace: old.DeliveryID, Title: &title, Message: &message, SenderProfile: profile})
	if err != nil {
		t.Fatal(err)
	}
	d := plan.Delivery()
	createdAt, _ := pkg.Timestamp(cdRewriteAt)
	if d.DeliveryID == old.DeliveryID || d.CreatedAt != createdAt || *d.Title != title || *d.Message != message || *d.SenderProfile != *profile || d.Recipient != nil || *d.Channel != *old.Channel {
		t.Fatalf("%+v", d)
	}
	if d.PackageID != old.PackageID || d.VersionID != old.VersionID || d.SubjectDigest != old.SubjectDigest || !slices.Equal(d.SignatureIDs, old.SignatureIDs) || len(d.EvidenceRefs) != 0 {
		t.Fatalf("signed facts changed: %+v", d)
	}
	if !reflect.DeepEqual(plan.Replaced(), old) {
		t.Fatalf("%+v", plan.Replaced())
	}
	if digest, err := pkg.DeliveryDigest(ctx, d, l); err != nil || digest != plan.DeliveryDigest() {
		t.Fatal(digest, err)
	}
	next, written := cdWriteZIP(t, plan.Source())
	if written.ArtifactDigest != artifactDigest(t, next) || written.Bytes != int64(len(next)) || written.ArtifactDigest == artifactDigest(t, original) {
		t.Fatal("artifact digest/size", written)
	}
	if !bytes.Equal(original, kept) {
		t.Fatal("the original ZIP changed")
	}
	got := cdVerify(t, zipSource(t, next, l))
	if !reflect.DeepEqual(got.Result, base.Result) || !reflect.DeepEqual(got.Signatures, base.Signatures) || !reflect.DeepEqual(got.Content, base.Content) || !reflect.DeepEqual(got.Evidence.Items, base.Evidence.Items) {
		t.Fatalf("%+v", got.Result)
	}
	before, after := cdDeliveries(base), cdDeliveries(got)
	if _, ok := after[old.DeliveryID]; ok || len(after) != len(before) {
		t.Fatal("old Delivery kept", after)
	}
	if item := after[d.DeliveryID]; !item.Valid || item.Digest != plan.DeliveryDigest() || !reflect.DeepEqual(item.Delivery, d) {
		t.Fatalf("%+v", item)
	}
	for id, item := range before {
		if id != old.DeliveryID && !reflect.DeepEqual(after[id], item) {
			t.Fatal("another Delivery changed", id)
		}
	}
	// Every other file, including V2's Deliveries, is byte for byte the original.
	beforeEntries, beforeData := readZIPTree(t, original, l)
	afterEntries, afterData := readZIPTree(t, next, l)
	if len(afterData) != len(beforeData) || len(afterEntries) != len(beforeEntries) {
		t.Fatal("tree shape changed")
	}
	for p, b := range beforeData {
		if p == cdDeliveryPath(old.DeliveryID) {
			if _, ok := afterData[p]; ok {
				t.Fatal("old delivery.json kept")
			}
			continue
		}
		if !bytes.Equal(afterData[p], b) {
			t.Fatal("rewrite changed", p)
		}
	}
	if stored, err := pkg.ReadDelivery(ctx, bytes.NewReader(afterData[cdDeliveryPath(d.DeliveryID)]), l); err != nil || !reflect.DeepEqual(stored, d) {
		t.Fatal(stored, err)
	}
	// A rewrite of a rewrite, here with no display material at all, from a
	// ZIP and directly from the plan.
	for name, src := range map[string]pkg.SnapshotSource{"zip": zipSource(t, next, l), "plan": plan.Source()} {
		again, err := cdRewrite(src, pkg.CompleteDeliveryRewrite{Replace: d.DeliveryID})
		if err != nil {
			t.Fatal(name, err)
		}
		bare := again.Delivery()
		if bare.Title != nil || bare.Message != nil || bare.SenderProfile != nil || bare.DeliveryID == d.DeliveryID || bare.DeliveryID == old.DeliveryID || !slices.Equal(bare.SignatureIDs, old.SignatureIDs) {
			t.Fatalf("%s: %+v", name, bare)
		}
		third, _ := cdWriteZIP(t, again.Source())
		if v := cdVerify(t, zipSource(t, third, l)); !reflect.DeepEqual(v.Result, base.Result) || !cdDeliveries(v)[bare.DeliveryID].Valid {
			t.Fatalf("%s: %+v", name, v.Result)
		}
	}
	// Tampering is still detected in the output.
	tree := &memorySource{data: afterData}
	for _, e := range afterEntries {
		tree.entries = append(tree.entries, e)
	}
	changed := d
	changed.SubjectDigest = pkg.ContentIDForBytes(nil)
	tree.setFile(cdDeliveryPath(d.DeliveryID), jsonBytes(t, changed))
	if v := cdVerify(t, tree); v.Result.Evidence != pkg.EvidenceInvalid {
		t.Fatalf("%+v", v.Result)
	}
	if _, err = cdRewrite(tree, pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}); err == nil {
		t.Fatal("rewrote a Package with invalid evidence")
	}
	tree.setFile(cdDeliveryPath(d.DeliveryID), afterData[cdDeliveryPath(d.DeliveryID)])
	for p := range afterData {
		if len(p) > 25 && p[:25] == ".packtell/objects/sha256/" {
			tree.setFile(p, bytes.Repeat([]byte("x"), len(afterData[p])))
			break
		}
	}
	if v, _ := pkg.Verify(ctx, tree, l, pkg.VerificationOptions{Support: pkg.CompleteSupport(), ProveCompleteness: true}); v.Result.CommittedIntegrity != pkg.IntegrityInvalid {
		t.Fatalf("%+v", v.Result)
	}
}

func TestRewriteCompleteDeliveryAvoidsReservedIDs(t *testing.T) {
	entropy := func() io.Reader { return vdEntropy() }
	first, err := cdRewrite(treeFixture(t, "multi-delivery"), pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, Entropy: entropy()})
	if err != nil {
		t.Fatal(err)
	}
	reserved := pkg.UUID(first.Delivery().DeliveryID)
	second, err := cdRewrite(treeFixture(t, "multi-delivery"), pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, Entropy: entropy(), ReservedIDs: []pkg.UUID{reserved}})
	if err != nil {
		t.Fatal(err)
	}
	if id := pkg.UUID(second.Delivery().DeliveryID); id == reserved || id == pkg.UUID(cdDelivery30) || id == pkg.UUID(cdDelivery31) {
		t.Fatal("reused", id)
	}
	if _, err = cdRewrite(treeFixture(t, "multi-delivery"), pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, ReservedIDs: []pkg.UUID{"bad"}}); err == nil {
		t.Fatal("invalid reserved ID accepted")
	}
}

func TestRewriteCompleteDeliveryDetectsSourceDrift(t *testing.T) {
	s := treeFixture(t, "multi-delivery")
	plan, err := cdRewrite(s, pkg.CompleteDeliveryRewrite{Replace: cdDelivery30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cdRewrite(plan.Source(), pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*memorySource){
		"payload": func(s *memorySource) { s.setFile("hello.txt", []byte("HELLO\n")) },
		"delivery": func(s *memorySource) {
			s.setFile(cdDeliveryPath(cdDelivery31), append(bytes.Clone(s.data[cdDeliveryPath(cdDelivery31)]), ' '))
		},
		"removed": func(s *memorySource) { delete(s.data, ".packtell/metadata/notes.json") },
	} {
		t.Run(name, func(t *testing.T) {
			s := treeFixture(t, "multi-delivery")
			plan, err := cdRewrite(s, pkg.CompleteDeliveryRewrite{Replace: cdDelivery30})
			if err != nil {
				t.Fatal(err)
			}
			change(s)
			var out bytes.Buffer
			if _, err = pkg.WriteZIP(context.Background(), plan.Source(), &out, pkg.ZIPOptions{DisplayDirectory: "Filing", Method: zip.Store}, conformancePolicy(), pkg.CompleteSupport()); !errors.Is(err, pkg.ErrTransferDrift) {
				t.Fatal(err)
			}
		})
	}
}

func TestRewriteCompleteDeliveryRejects(t *testing.T) {
	ctx := context.Background()
	l := pkg.DefaultLimits()
	bad, http := "\xff", "http://example.test/p"
	for name, c := range map[string]struct {
		source  func(*testing.T) pkg.SnapshotSource
		request pkg.CompleteDeliveryRewrite
		code    pkg.ReasonCode
		is      error
	}{
		"single-version":      {source: func(t *testing.T) pkg.SnapshotSource { return vdTree(t, "vd-single-version-v3") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, is: pkg.ErrVersionDeliveryInput},
		"single-version plan": {source: func(t *testing.T) pkg.SnapshotSource { return signedSharedPlan(t, nil).Source() }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, is: pkg.ErrVersionDeliveryInput},
		"tampered object": {source: func(t *testing.T) pkg.SnapshotSource {
			s := treeFixture(t, "multi-delivery")
			s.setFile(".packtell/objects/sha256/58/5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03", []byte("HELLO\n"))
			return s
		}, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, code: pkg.ReasonObjectHashMismatch, is: pkg.ErrCompleteDeliverySource},
		"missing object": {source: func(t *testing.T) pkg.SnapshotSource {
			s := treeFixture(t, "multi-delivery")
			s.remove(".packtell/objects/sha256/58/5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03")
			return s
		}, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, code: pkg.ReasonMissingObject, is: pkg.ErrCompleteDeliverySource},
		"invalid signature": {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "bad-signature") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, code: pkg.ReasonBadSignature, is: pkg.ErrCompleteDeliverySource},
		"dirty": {source: func(t *testing.T) pkg.SnapshotSource {
			s := treeFixture(t, "multi-delivery")
			s.setFile("hello.txt", []byte("dirty\n"))
			return s
		}, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, is: pkg.ErrCompleteDeliverySource},
		"unknown Delivery":    {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "multi-delivery") }, request: pkg.CompleteDeliveryRewrite{Replace: pkg.DeliveryID(memoryID(99))}, code: pkg.ReasonInvalidEvidence},
		"invalid Delivery ID": {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "multi-delivery") }, request: pkg.CompleteDeliveryRewrite{Replace: "not-a-uuid"}, code: pkg.ReasonInvalidSchema},
		"non-HEAD Delivery":   {source: func(t *testing.T) pkg.SnapshotSource { s, _ := cdTwoVersionSource(t); return s }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery30}, code: pkg.ReasonInvalidEvidence},
		"evidence_refs":       {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "later-evidence-append") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery30}, code: pkg.ReasonInvalidEvidence},
		"embedded receipt": {source: func(t *testing.T) pkg.SnapshotSource {
			s := treeFixture(t, "multi-delivery")
			e := anchorFromSource(t, treeFixture(t, "later-evidence-append"))
			d := deliveriesFromSource(t, s)[1]
			if d.DeliveryID != cdDelivery31 {
				t.Fatal(d.DeliveryID)
			}
			e.Subject.EvidenceID = pkg.EvidenceID(memoryID(42))
			e.Kind = "delivery_receipt"
			e.Subject.Schema, _ = pkg.EvidenceSubjectSchema(e.Kind)
			e.Subject.DeliveryID = d.DeliveryID
			e.Subject.DeliveryDigest, _ = pkg.DeliveryDigest(ctx, d, l)
			e.Subject.Outcome = "received"
			e = resignEvidence(t, e)
			s.addFile(evidencePath(e.Subject.EvidenceID), jsonBytes(t, e))
			if v := cdVerify(t, s); v.Result.Evidence != pkg.EvidenceValid {
				t.Fatalf("%+v", v.Result)
			}
			// The receipt does not hold Delivery 30 back.
			if _, err := cdRewrite(s, pkg.CompleteDeliveryRewrite{Replace: cdDelivery30}); err != nil {
				t.Fatal(err)
			}
			return s
		}, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31}, code: pkg.ReasonInvalidEvidence},
		"bad sender_profile": {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "multi-delivery") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, SenderProfile: &pkg.SenderProfile{ProfileID: pkg.UUID(memoryID(92)), Address: http, VersionName: "v"}}, code: pkg.ReasonInvalidSchema},
		"bad title":          {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "multi-delivery") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, Title: &bad}, code: pkg.ReasonInvalidSchema},
		"bad message":        {source: func(t *testing.T) pkg.SnapshotSource { return treeFixture(t, "multi-delivery") }, request: pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, Message: &bad}, code: pkg.ReasonInvalidSchema},
	} {
		t.Run(name, func(t *testing.T) {
			source := c.source(t)
			var before map[string][]byte
			if s, ok := source.(*memorySource); ok {
				before = map[string][]byte{}
				for p, b := range s.data {
					before[p] = bytes.Clone(b)
				}
			}
			plan, err := cdRewrite(source, c.request)
			if err == nil {
				t.Fatal("rewritten")
			}
			if c.is != nil && !errors.Is(err, c.is) {
				t.Fatal(err)
			}
			if c.code != "" {
				requireCode(t, err, c.code)
			}
			if plan.DeliveryDigest() != "" || plan.Delivery().DeliveryID != "" {
				t.Fatal("failed rewrite returned a plan")
			}
			if s, ok := source.(*memorySource); ok && !reflect.DeepEqual(s.data, before) {
				t.Fatal("rewrite changed its source")
			}
		})
	}
}
