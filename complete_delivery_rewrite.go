// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"time"
)

// CompleteDeliveryRewrite selects the new unsigned display information of an
// offline full-history Package's embedded Delivery.
type CompleteDeliveryRewrite struct {
	// Replace is the embedded Delivery to replace. It must be a valid
	// Delivery of the HEAD Version with empty evidence_refs that no embedded
	// evidence names (a delivery_receipt binds its delivery_digest).
	Replace DeliveryID
	// Title, Message and SenderProfile become the new Delivery's unsigned
	// display material (PKG-DELIVERY-010); nil leaves a field absent.
	Title, Message *string
	SenderProfile  *SenderProfile
	// At is created_at of the new Delivery and the time of its delivery_id.
	At time.Time
	// Entropy for the delivery_id; nil uses crypto/rand.
	Entropy io.Reader
	// ReservedIDs are further identities the new delivery_id must not reuse,
	// such as the Host's delivery records.
	ReservedIDs []UUID
}

// CompleteDeliveryRewritePlan is a sealed, immutable plan of the source
// Package with one embedded Delivery replaced. Only the new delivery.json is
// held in memory; every other file is re-read from the source and must match
// the bytes fingerprinted at planning.
type CompleteDeliveryRewritePlan struct{ state *completeDeliveryRewrite }

type completeDeliveryRewrite struct {
	source   SnapshotSource
	l        Limits
	entries  []TreeEntry
	path     string // the new delivery.json
	document []byte
	files    map[string]plannedFile // every other planned file
	delivery Delivery
	replaced Delivery
	digest   ContentID
}

// Source exposes the planned tree to WriteZIP or PublishDirectory (with
// CompleteSupport()). A file whose source bytes changed since planning fails
// with ErrTransferDrift.
func (p CompleteDeliveryRewritePlan) Source() SnapshotSource {
	return completeDeliveryRewriteSource{p.state}
}

// Delivery is the new delivery.json.
func (p CompleteDeliveryRewritePlan) Delivery() Delivery {
	if p.state == nil {
		return Delivery{}
	}
	return cloneDelivery(p.state.delivery)
}

// DeliveryDigest is the new Delivery's delivery_digest (PKG-CONTRACT-015).
func (p CompleteDeliveryRewritePlan) DeliveryDigest() ContentID {
	if p.state == nil {
		return ""
	}
	return p.state.digest
}

// Replaced is the source Delivery the plan leaves out.
func (p CompleteDeliveryRewritePlan) Replaced() Delivery {
	if p.state == nil {
		return Delivery{}
	}
	return cloneDelivery(p.state.replaced)
}

func cloneDelivery(d Delivery) Delivery {
	text := func(s *string) *string {
		if s == nil {
			return nil
		}
		v := *s
		return &v
	}
	d.Recipient, d.Purpose, d.Channel, d.Title, d.Message = text(d.Recipient), text(d.Purpose), text(d.Channel), text(d.Title), text(d.Message)
	if d.SenderProfile != nil {
		profile := *d.SenderProfile
		d.SenderProfile = &profile
	}
	d.SignatureIDs = slices.Clone(d.SignatureIDs)
	d.EvidenceRefs = slices.Clone(d.EvidenceRefs)
	return d
}

// RewriteCompleteDelivery plans an offline full-history Package with only its
// embedded Delivery request.Replace swapped for a new Delivery (new
// delivery_id, created_at = request.At) carrying the requested unsigned
// display material (PKG-DELIVERY-010). The new Delivery keeps the Version,
// subject digest, signature_ids, recipient, purpose and channel of the one it
// replaces. Every other file, including every Version, object, signature,
// portable memory, history and other Delivery, is reused byte for byte;
// nothing is re-signed and no Signer is involved. The written artifact is a
// new container whose artifact digest and size differ from the source.
//
// source is an earlier artifact (NewZIPSource), a Directory or another
// plan's Source(). It must verify with a completeness proof as structure
// VALID, working CLEAN, committed integrity VALID, history FULL, signature
// VALID and evidence VALID or ABSENT, with no other reason code; otherwise
// the error is ErrCompleteDeliverySource. A single-version representation
// returns ErrVersionDeliveryInput. A Replace that is unknown, invalid, not of
// HEAD, carries evidence_refs or is named by embedded evidence is refused
// with INVALID_EVIDENCE: a receipt-bound Delivery is never replaced. support is
// CompleteSupport() when it names none. The plan writes nothing; it is read
// back and verified before it is returned.
func RewriteCompleteDelivery(ctx context.Context, source SnapshotSource, request CompleteDeliveryRewrite, l Limits, support CapabilitySupport) (out CompleteDeliveryRewritePlan, err error) {
	if err = l.Validate(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if source == nil {
		return out, schemaError("missing complete Delivery source")
	}
	if err = UUID(request.Replace).Validate(); err != nil {
		return out, err
	}
	createdAt, err := Timestamp(request.At)
	if err != nil {
		return out, err
	}
	// Check caller text before reading the source.
	display := map[string]any{}
	if request.Title != nil {
		display["title"] = *request.Title
	}
	if request.Message != nil {
		display["message"] = *request.Message
	}
	if request.SenderProfile != nil {
		display["sender_profile"] = request.SenderProfile.value()
		if _, err = parseSenderProfile(display["sender_profile"]); err != nil {
			return out, err
		}
	}
	if err = validateOptionalValue(ctx, display, l, 0); err != nil {
		return out, err
	}
	if len(support.Capabilities) == 0 {
		support = CompleteSupport()
	}
	snapshot, err := source.BeginSnapshot(ctx)
	if err != nil {
		if snapshot != nil {
			err = errors.Join(err, snapshot.Close())
		}
		return out, err
	}
	if snapshot == nil {
		return out, schemaError("missing complete Delivery observation")
	}
	defer func() {
		err = errors.Join(err, snapshot.Close())
		if err != nil {
			out = CompleteDeliveryRewritePlan{}
		}
	}()
	if _, err = ReadRoot(ctx, snapshot, l, withDeliverySupport(support)); err != nil {
		return out, err
	}
	options := VerificationOptions{Support: support, ProveCompleteness: true}
	before, err := Verify(ctx, borrowedTransferTree{snapshot}, l, options)
	if err != nil {
		return out, err
	}
	if err = checkRewritableComplete(before.Result); err != nil {
		return out, err
	}
	h, err := ReadHistory(ctx, snapshot, l, support)
	if err != nil {
		return out, err
	}
	var old *DeliveryItem
	for i, item := range before.Evidence.Deliveries {
		if item.Delivery.DeliveryID == request.Replace {
			old = &before.Evidence.Deliveries[i]
		}
	}
	if old == nil || !old.Valid {
		return out, protocolError(ReasonInvalidEvidence, "Delivery to replace is not a valid embedded Delivery")
	}
	if HEAD(old.Delivery.VersionID) != h.Root.HEAD {
		return out, protocolError(ReasonInvalidEvidence, "Delivery to replace is not of the HEAD Version")
	}
	if len(old.Delivery.EvidenceRefs) != 0 {
		return out, protocolError(ReasonInvalidEvidence, "Delivery to replace carries evidence references")
	}
	nodes := map[string]TreeEntry{}
	for _, e := range h.Root.Entries {
		nodes[e.Path] = e
	}
	ids := append(h.KnownIDs(), request.ReservedIDs...)
	for _, e := range h.Root.Entries {
		if !strings.HasPrefix(e.Path, ".packtell/verification/") && !strings.HasPrefix(e.Path, ".packtell/evidence/") {
			continue
		}
		for _, part := range strings.Split(e.Path, "/") {
			if part = strings.TrimSuffix(part, ".json"); validUUID(part) {
				ids = append(ids, UUID(part))
			}
		}
		if e.Kind != "file" || !strings.HasPrefix(e.Path, ".packtell/evidence/objects/") {
			continue
		}
		b, err := readRootBytes(ctx, snapshot, nodes, e.Path, l.MaxJSONBytes)
		if err != nil {
			return out, err
		}
		envelope, err := ReadEvidenceEnvelope(ctx, bytes.NewReader(b), l)
		if err != nil {
			return out, err
		}
		if envelope.Subject.DeliveryID == request.Replace {
			return out, protocolError(ReasonInvalidEvidence, "embedded evidence names the Delivery to replace")
		}
	}
	memory, err := readPortableMemory(ctx, snapshot, h, l)
	if err != nil {
		return out, err
	}
	generator, err := NewIDGenerator(request.Entropy, append(ids, memory.KnownIDs()...))
	if err != nil {
		return out, err
	}
	id, err := generator.Generate(ctx, request.At)
	if err != nil {
		return out, err
	}
	// validatedDelivery re-parses d, so the result owns every value.
	d := old.Delivery
	d.DeliveryID, d.CreatedAt, d.EvidenceRefs = DeliveryID(id), createdAt, []EvidenceRef{}
	d.Title, d.Message, d.SenderProfile = request.Title, request.Message, request.SenderProfile
	if d, err = validatedDelivery(ctx, d, l); err != nil {
		return out, err
	}
	p := &completeDeliveryRewrite{source: source, l: l, path: ".packtell/evidence/deliveries/" + string(d.DeliveryID) + "/delivery.json", delivery: d, replaced: cloneDelivery(old.Delivery)}
	if p.document, err = CanonicalJSON(ctx, deliveryValue(d, false), l); err != nil {
		return out, err
	}
	if p.digest, err = DeliveryDigest(ctx, d, l); err != nil {
		return out, err
	}
	oldDir := ".packtell/evidence/deliveries/" + string(request.Replace)
	kept := slices.DeleteFunc(slices.Clone(h.Root.Entries), func(e TreeEntry) bool {
		return e.Path == oldDir || strings.HasPrefix(e.Path, oldDir+"/")
	})
	digests, _, err := fingerprintTransfer(ctx, snapshot, kept, nil, l)
	if err != nil {
		return out, err
	}
	p.files = map[string]plannedFile{}
	for _, e := range kept {
		if e.Kind == "file" {
			p.files[e.Path] = plannedFile{digests[e.Path], e.Size}
		}
	}
	if p.entries, err = PreflightTree(ctx, append(kept, TreeEntry{Path: p.path, Kind: "file", Size: int64(len(p.document))}), l); err != nil {
		return out, err
	}
	if err = snapshot.CheckStable(ctx); err != nil {
		return out, err
	}
	// Read the planned tree back through the verifier on this observation.
	after, err := Verify(ctx, borrowedTransferTree{&completeDeliveryRewriteSnapshot{p, snapshot}}, l, options)
	if err != nil {
		return out, err
	}
	found := false
	for _, item := range after.Evidence.Deliveries {
		found = found || item.Delivery.DeliveryID == d.DeliveryID && item.Valid && item.Digest == p.digest
		if item.Delivery.DeliveryID == request.Replace {
			found = false
			break
		}
	}
	if !found || len(after.Evidence.Deliveries) != len(before.Evidence.Deliveries) || !reflect.DeepEqual(after.Result, before.Result) {
		return out, protocolError(ReasonInvalidEvidence, "planned Delivery rewrite does not read back")
	}
	if err = snapshot.CheckStable(ctx); err != nil {
		return out, err
	}
	return CompleteDeliveryRewritePlan{p}, nil
}

// ErrCompleteDeliverySource: the source of RewriteCompleteDelivery did not
// verify as a VALID, CLEAN, FULL and validly signed full-history Package. It
// is joined with the first non-OK reason code as a ProtocolError, if any.
var ErrCompleteDeliverySource = errors.New("complete Delivery rewrite needs a VALID, CLEAN, FULL and validly signed full-history Package")

// checkRewritableComplete requires a source free of every negative
// observation: only such a Package is reused without re-verification.
func checkRewritableComplete(r Result) error {
	if r.Structure == StructureValid && r.WorkingState == WorkingClean && r.CommittedIntegrity == IntegrityValid && r.HistoryCompleteness == HistoryFull && r.Signature == SignatureValid && (r.Evidence == EvidenceValid || r.Evidence == EvidenceAbsent) && slices.Equal(r.ReasonCodes, []ReasonCode{ReasonOK}) {
		return nil
	}
	for _, c := range r.ReasonCodes {
		if c != ReasonOK {
			return errors.Join(ErrCompleteDeliverySource, protocolError(c, "source verification"))
		}
	}
	return ErrCompleteDeliverySource
}

type completeDeliveryRewriteSource struct{ p *completeDeliveryRewrite }

func (s completeDeliveryRewriteSource) BeginSnapshot(ctx context.Context) (TreeSnapshot, error) {
	if s.p == nil {
		return nil, schemaError("missing complete Delivery rewrite plan")
	}
	inner, err := s.p.source.BeginSnapshot(ctx)
	if err != nil {
		if inner != nil {
			err = errors.Join(err, inner.Close())
		}
		return nil, err
	}
	if inner == nil {
		return nil, schemaError("missing source observation")
	}
	// Listing first also binds a native Directory observation before Open.
	listed, err := inner.List(ctx, s.p.l.MaxEntries)
	if err == nil {
		sizes := map[string]int64{}
		for _, e := range listed {
			if e.Kind == "file" {
				sizes[e.Path] = e.Size
			}
		}
		for path, want := range s.p.files {
			if size, ok := sizes[path]; !ok || size != want.size {
				err = ErrTransferDrift
				break
			}
		}
	}
	if err != nil {
		return nil, errors.Join(err, inner.Close())
	}
	return &completeDeliveryRewriteSnapshot{s.p, inner}, nil
}

// completeDeliveryRewriteSnapshot serves the new delivery.json from the plan
// and every other file from inner, checked against its planned digest.
type completeDeliveryRewriteSnapshot struct {
	p     *completeDeliveryRewrite
	inner TreeSnapshot
}

func (s *completeDeliveryRewriteSnapshot) List(ctx context.Context, max int) ([]TreeEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(s.p.entries) > max {
		return nil, protocolError(ReasonResourceLimit, "tree entry limit")
	}
	return slices.Clone(s.p.entries), nil
}
func (s *completeDeliveryRewriteSnapshot) Open(ctx context.Context, path string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == s.p.path {
		return io.NopCloser(bytes.NewReader(bytes.Clone(s.p.document))), nil
	}
	want, ok := s.p.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	r, err := s.inner.Open(ctx, path)
	if err != nil {
		if r != nil {
			err = errors.Join(err, r.Close())
		}
		if errors.Is(err, fs.ErrNotExist) {
			err = errors.Join(ErrTransferDrift, err)
		}
		return nil, err
	}
	if r == nil {
		return nil, ErrTransferDrift
	}
	return &plannedFileReader{r: r, limited: io.LimitReader(r, want.size+1), hash: sha256.New(), want: want}, nil
}
func (s *completeDeliveryRewriteSnapshot) CheckStable(ctx context.Context) error {
	return s.inner.CheckStable(ctx)
}
func (s *completeDeliveryRewriteSnapshot) Close() error { return s.inner.Close() }

// plannedFileReader never ends successfully with bytes that differ from the
// ones fingerprinted at planning.
type plannedFile struct {
	digest [32]byte
	size   int64
}
type plannedFileReader struct {
	r       io.ReadCloser
	limited io.Reader
	hash    hash.Hash
	want    plannedFile
	n       int64
}

func (v *plannedFileReader) Read(p []byte) (int, error) {
	n, err := v.limited.Read(p)
	v.n += int64(n)
	_, _ = v.hash.Write(p[:n])
	if v.n > v.want.size || err == io.EOF && (v.n != v.want.size || !bytes.Equal(v.hash.Sum(nil), v.want.digest[:])) {
		return n, ErrTransferDrift
	}
	return n, err
}
func (v *plannedFileReader) Close() error { return v.r.Close() }
