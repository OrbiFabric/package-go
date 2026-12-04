// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	pkg "github.com/orbifabric/package-go"
	"github.com/orbifabric/package-go/conformance"
)

const (
	vdLevel      = "Version Delivery Verifier"
	receiptLevel = "Version Delivery Receipt Verifier"
)

// isBaseSuiteFixture: the shared manifest lists every fixture of the pinned
// commit; vd-* fixtures are embedded only in the Version Delivery snapshot.
func isBaseSuiteFixture(id string) bool { return !strings.HasPrefix(id, "vd-") }

func isVersionDeliveryLevel(level string) bool { return level == vdLevel || level == receiptLevel }

type vdManifest struct {
	Levels   []string `json:"levels"`
	Fixtures []struct {
		ID        string   `json:"id"`
		Levels    []string `json:"levels"`
		SHA256    string   `json:"sha256"`
		Runs      int      `json:"runs"`
		TrustPins []struct {
			Purpose     string `json:"purpose"`
			Fingerprint string `json:"fingerprint"`
		} `json:"trust_pins"`
	} `json:"fixtures"`
	CapabilityFallback []struct {
		Capability string          `json:"capability"`
		Expected   json.RawMessage `json:"expected"`
	} `json:"capability_fallback"`
}

type vdFixtureFile struct {
	Input struct {
		Kind    string
		Bytes   string `json:"bytes_base64"`
		Entries []struct {
			Path, Kind string
			Bytes      string `json:"bytes_base64"`
		}
		// Receipt cases (input kind version_delivery_receipt).
		Envelope string `json:"envelope_base64"`
		Artifact *struct {
			Kind  string
			Bytes string `json:"bytes_base64"`
		}
	}
	Expected json.RawMessage
}

func readVDManifest(t *testing.T) vdManifest {
	t.Helper()
	if err := conformance.VerifyVersionDeliveryAssets(); err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "conformance/manifest.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var m vdManifest
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func readVDFixture(t *testing.T, id string) vdFixtureFile {
	t.Helper()
	b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "fixtures/"+id+".json")
	if err != nil {
		t.Fatal(err)
	}
	var f vdFixtureFile
	if err = json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// vdTree returns the fixture tree as an in-memory Host observation.
func vdTree(t *testing.T, id string) *memorySource {
	t.Helper()
	f := readVDFixture(t, id)
	s := &memorySource{data: map[string][]byte{}}
	for _, e := range f.Input.Entries {
		entry := pkg.TreeEntry{Path: e.Path, Kind: e.Kind}
		if e.Kind == "file" {
			b, err := base64.StdEncoding.DecodeString(e.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			entry.Size = int64(len(b))
			s.data[e.Path] = b
		}
		s.entries = append(s.entries, entry)
	}
	return s
}

func vdSource(t *testing.T, id string) pkg.SnapshotSource {
	t.Helper()
	f := readVDFixture(t, id)
	if f.Input.Kind == "zip" {
		b, err := base64.StdEncoding.DecodeString(f.Input.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return zipSource(t, b, conformancePolicy())
	}
	return vdTree(t, id)
}

// compareExact requires every expected dimension to be equal, including
// NOT_CHECKED, and the expected reason codes (exactly, for SINGLE_VERSION).
func compareExact(t *testing.T, got pkg.Result, expected json.RawMessage) {
	t.Helper()
	var want map[string]any
	if err := json.Unmarshal(expected, &want); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	var actual map[string]any
	if err := json.Unmarshal(b, &actual); err != nil {
		t.Fatal(err)
	}
	for k, w := range want {
		if k == "reason_codes" {
			var g, e []string
			for _, c := range actual[k].([]any) {
				g = append(g, c.(string))
			}
			for _, c := range w.([]any) {
				e = append(e, c.(string))
			}
			slices.Sort(g)
			slices.Sort(e)
			// PKG-CONTRACT-021 requires at least the expected codes. Every
			// single-version and fallback result must match the set exactly.
			exact := want["representation"] == string(pkg.RepresentationSingleVersion) || want["recognition"] == string(pkg.Unsupported)
			for _, code := range e {
				if !slices.Contains(g, code) {
					t.Errorf("reason_codes=%v missing %s", g, code)
				}
			}
			if exact && !slices.Equal(g, e) {
				t.Errorf("reason_codes=%v want exactly %v", g, e)
			}
			continue
		}
		if actual[k] != w {
			t.Errorf("%s=%v want %v", k, actual[k], w)
		}
	}
}

func formatRequiresDelivery(t *testing.T, id string) bool {
	t.Helper()
	f := readVDFixture(t, id)
	for _, e := range f.Input.Entries {
		if e.Path == ".packtell/format.json" {
			b, _ := base64.StdEncoding.DecodeString(e.Bytes)
			var format struct {
				Required []string `json:"required_capabilities"`
			}
			if err := json.Unmarshal(b, &format); err != nil {
				t.Fatal(err)
			}
			return slices.Contains(format.Required, pkg.CapabilityVersionDelivery)
		}
	}
	return f.Input.Kind == "zip" // both ZIP fixtures wrap a declared representation
}

// TestVersionDeliveryVerifierConformance runs every fixture of the Version
// Delivery Verifier level of the pinned package-spec with a delivery-capable
// Verifier and requires the exact expected result. A case with runs=N is
// verified N times from the same bytes with identical results and artifact
// digests (runs_policy).
func TestVersionDeliveryVerifierConformance(t *testing.T) {
	m := readVDManifest(t)
	if !slices.Contains(m.Levels, vdLevel) || conformance.VersionDeliverySpecCommit != pkg.VersionDeliverySpecCommit {
		t.Fatal("Version Delivery authority", m.Levels)
	}
	ran, passed := 0, 0
	for _, row := range m.Fixtures {
		if !slices.Contains(row.Levels, vdLevel) {
			continue
		}
		ran++
		ok := t.Run(row.ID, func(t *testing.T) {
			pins := []pkg.TrustPin{}
			for _, p := range row.TrustPins {
				switch p.Purpose {
				case "version_signature":
					pins = append(pins, pkg.VersionSignatureTrustPin(pkg.ContentID(p.Fingerprint)))
				case "representation_signature":
					pins = append(pins, pkg.RepresentationTrustPin(pkg.ContentID(p.Fingerprint)))
				default:
					t.Fatal("unknown trust pin purpose", p.Purpose)
				}
			}
			trust, err := pkg.PinnedTrust(pins...)
			if err != nil {
				t.Fatal(err)
			}
			b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "fixtures/"+row.ID+".json")
			if err != nil || string(pkg.ContentIDForBytes(b)) != row.SHA256 {
				t.Fatal("fixture bytes differ from the manifest row", err)
			}
			f := readVDFixture(t, row.ID)
			var first []byte
			var firstDigest pkg.ContentID
			for run := 0; run < max(1, row.Runs); run++ {
				source := vdSource(t, row.ID)
				got, err := pkg.Verify(context.Background(), source, conformancePolicy(), pkg.VerificationOptions{Support: pkg.VersionDeliverySupport(), Trust: trust})
				b, _ = json.Marshal(got.Result)
				t.Logf("authority=%s run=%d actual=%s error=%v", conformance.VersionDeliverySpecCommit, run+1, b, err)
				compareExact(t, got.Result, f.Expected)
				if got.Result.Structure == pkg.StructureValid && err != nil {
					t.Fatal(err)
				}
				if got.Result.Representation == pkg.RepresentationSingleVersion && got.Result.HistoryCompleteness == pkg.HistoryFull {
					t.Fatal("single version reported FULL")
				}
				if s, ok := source.(*memorySource); ok && s.closes != 1 {
					t.Fatal("owning observation must close once", s.closes)
				}
				// runs_policy: every run gives the same result and artifact digest.
				var digest pkg.ContentID
				if f.Input.Kind == "zip" {
					raw, _ := base64.StdEncoding.DecodeString(f.Input.Bytes)
					if digest, _, err = pkg.ArtifactDigestOf(context.Background(), bytes.NewReader(raw), conformancePolicy()); err != nil {
						t.Fatal(err)
					}
				}
				if run == 0 {
					first, firstDigest = b, digest
				} else if !bytes.Equal(first, b) || digest != firstDigest {
					t.Fatalf("run %d differs: %s %s / %s %s", run+1, b, digest, first, firstDigest)
				}
			}
		})
		if ok {
			passed++
		}
	}
	t.Logf("Version Delivery Verifier: %d/%d fixtures pass (spec %s)", passed, ran, conformance.VersionDeliverySpecCommit)
	if ran != 44 {
		t.Fatal("unexpected Version Delivery inventory", ran)
	}
}

// TestVersionDeliveryCapabilityFallback: a Verifier without the capability
// fails closed on every representation and keeps legacy results elsewhere.
func TestVersionDeliveryCapabilityFallback(t *testing.T) {
	m := readVDManifest(t)
	if len(m.CapabilityFallback) != 1 || m.CapabilityFallback[0].Capability != pkg.CapabilityVersionDelivery {
		t.Fatal("fallback inventory", m.CapabilityFallback)
	}
	fallback := m.CapabilityFallback[0].Expected
	fellBack := 0
	for _, row := range m.Fixtures {
		if !slices.Contains(row.Levels, vdLevel) {
			continue
		}
		t.Run(row.ID, func(t *testing.T) {
			got, err := pkg.Verify(context.Background(), vdSource(t, row.ID), conformancePolicy(), pkg.VerificationOptions{Support: pkg.CompleteSupport()})
			// A legacy Verifier reports none of the chapter 12 dimensions.
			if got.Result.Representation != pkg.RepresentationNotChecked || got.Result.VersionPayload != pkg.PayloadNotChecked || got.Result.RepresentationSignature != pkg.SignatureNotChecked || got.Result.RepresentationIdentity != pkg.IdentityUnknown || got.Result.SealedContext != pkg.SealedContextNotChecked || got.Result.Attachment != pkg.AttachmentNotChecked {
				t.Fatalf("legacy Verifier reported delivery dimensions: %+v", got.Result)
			}
			f := readVDFixture(t, row.ID)
			switch {
			case row.ID == "vd-zip-duplicate":
				// PKG-CONTRACT-021: the unsafe archive is rejected before the
				// capability is evaluated; the marker still says UNSUPPORTED.
				if got.Result.Recognition != pkg.Unsupported || !slices.Contains(got.Result.ReasonCodes, pkg.ReasonUnsafeArchive) || err == nil {
					t.Fatalf("%+v %v", got.Result, err)
				}
			case formatRequiresDelivery(t, row.ID):
				fellBack++
				compareExact(t, got.Result, fallback)
				requireCode(t, err, pkg.ReasonUnknownRequiredCapability)
			case slices.Contains(row.Levels, "Complete Reader"):
				// Legacy levels: the base dimensions of the fixture apply.
				var want map[string]json.RawMessage
				_ = json.Unmarshal(f.Expected, &want)
				for _, k := range []string{"representation", "version_payload", "representation_signature", "representation_identity", "sealed_context", "attachment"} {
					delete(want, k)
				}
				b, _ := json.Marshal(want)
				compareExact(t, got.Result, b)
			}
		})
	}
	if fellBack == 0 {
		t.Fatal("no capability fallback case ran")
	}
	t.Logf("capability fallback: %d representations fail closed with UNKNOWN_REQUIRED_CAPABILITY", fellBack)
}

// TestVersionDeliveryReceiptVerifierConformance runs every fixture of the
// Version Delivery Receipt Verifier level: one evidence-envelope.v1 as raw
// bytes and, optionally, the ZIP artifact it is checked against. Results and
// reason codes must equal the fixture exactly (receipt_policy).
func TestVersionDeliveryReceiptVerifierConformance(t *testing.T) {
	m := readVDManifest(t)
	if !slices.Contains(m.Levels, receiptLevel) {
		t.Fatal("Version Delivery Receipt authority", m.Levels)
	}
	ran, passed := 0, 0
	for _, row := range m.Fixtures {
		if !slices.Contains(row.Levels, receiptLevel) {
			continue
		}
		ran++
		ok := t.Run(row.ID, func(t *testing.T) {
			b, err := fs.ReadFile(conformance.VersionDeliveryAssets(), "fixtures/"+row.ID+".json")
			if err != nil || string(pkg.ContentIDForBytes(b)) != row.SHA256 {
				t.Fatal("fixture bytes differ from the manifest row", err)
			}
			f := readVDFixture(t, row.ID)
			if f.Input.Kind != "version_delivery_receipt" {
				t.Fatal("receipt input kind", f.Input.Kind)
			}
			envelope, err := base64.StdEncoding.DecodeString(f.Input.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			var artifact *pkg.VersionDeliveryReceiptArtifact
			if f.Input.Artifact != nil {
				raw, err := base64.StdEncoding.DecodeString(f.Input.Artifact.Bytes)
				if err != nil || f.Input.Artifact.Kind != "zip" {
					t.Fatal("receipt artifact", f.Input.Artifact.Kind, err)
				}
				artifact = &pkg.VersionDeliveryReceiptArtifact{Archive: &testArchiveSource{data: raw}}
			}
			got, err := pkg.VerifyVersionDeliveryReceipt(context.Background(), bytes.NewReader(envelope), artifact, conformancePolicy(), nil)
			actual, _ := json.Marshal(got.Result)
			t.Logf("authority=%s actual=%s error=%v", conformance.VersionDeliverySpecCommit, actual, err)
			if err != nil {
				t.Fatal(err)
			}
			var want, have map[string]any
			_ = json.Unmarshal(f.Expected, &want)
			_ = json.Unmarshal(actual, &have)
			for k, w := range want {
				if k == "reason_codes" {
					continue
				}
				if have[k] != w {
					t.Errorf("%s=%v want %v", k, have[k], w)
				}
			}
			var e struct {
				ReasonCodes []pkg.ReasonCode `json:"reason_codes"`
			}
			_ = json.Unmarshal(f.Expected, &e)
			g := slices.Clone(got.Result.ReasonCodes)
			slices.Sort(g)
			slices.Sort(e.ReasonCodes)
			if !slices.Equal(g, e.ReasonCodes) {
				t.Errorf("reason_codes=%v want exactly %v", g, e.ReasonCodes)
			}
			if got.Result.MatchesArtifact() != (got.Result.Receipt == pkg.ReceiptValid && got.Result.ReceiptRepresentation == pkg.ReceiptMatch && got.Result.ReceiptArtifact == pkg.ReceiptMatch) {
				t.Fatal("MatchesArtifact")
			}
			if (got.Result.Receipt == pkg.ReceiptValid) != (got.Identity == pkg.IdentityUntrusted) {
				t.Fatal("receipt issuer must stay UNTRUSTED without a Host rule and UNKNOWN when INVALID", got.Identity)
			}
		})
		if ok {
			passed++
		}
	}
	t.Logf("Version Delivery Receipt Verifier: %d/%d fixtures pass (spec %s)", passed, ran, conformance.VersionDeliverySpecCommit)
	if ran != 10 {
		t.Fatal("unexpected receipt inventory", ran)
	}
}

// conformance.Assets() is the whole machine tree of SpecCommit: every
// manifest fixture resolves, shared files are identical and directories
// merge both snapshots.
func TestConformanceAssetsAreTheWholeTree(t *testing.T) {
	if conformance.SpecCommit != conformance.VersionDeliverySpecCommit {
		t.Fatal("snapshots at different commits")
	}
	if err := conformance.VerifyAssets(); err != nil {
		t.Fatal(err)
	}
	all := conformance.Assets()
	files := 0
	if err := fs.WalkDir(all, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if p != "LICENSE" && p != "NOTICE" {
			files++
		}
		b, err := fs.ReadFile(all, p)
		if err != nil {
			return err
		}
		if vd, err := fs.ReadFile(conformance.VersionDeliveryAssets(), p); err == nil && !bytes.Equal(vd, b) {
			t.Fatal("shared file differs", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if files != 127 {
		t.Fatal("machine files", files)
	}
	m := readVDManifest(t)
	for _, row := range m.Fixtures {
		if _, err := fs.Stat(all, "fixtures/"+row.ID+".json"); err != nil {
			t.Fatal(row.ID, err)
		}
	}
	if err := fstest.TestFS(all, "conformance/manifest.v2.json", "fixtures/minimal-valid.json", "fixtures/vd-receipt-valid.json", "schemas/version-delivery-receipt-subject.v1.schema.json", "vectors/version-delivery.v1.json"); err != nil {
		t.Fatal(err)
	}
}
