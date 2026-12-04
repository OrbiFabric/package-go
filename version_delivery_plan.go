// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/orbifabric/package-go/internal/strict25519"
)

// VersionDeliveryRequest selects one committed Version and the delivery facts.
type VersionDeliveryRequest struct {
	VersionID VersionID
	// VersionSignatures names existing VersionSignatures of the target to
	// include with their original bytes. Each must verify VALID; none are
	// fabricated. Empty includes none (version_signature_ids is then []).
	VersionSignatures []SignatureID
	// Attachment, when set, becomes attachment.json: unsigned delivery
	// material outside the representation digest and every signature, never
	// part of the frozen Version. It must hold no credential, token, private
	// key, signed URL, absolute local path, database row ID, access code,
	// delivery link or recipient contact (PKG-VDELIV-040). An online delivery
	// usually sets none.
	Attachment *VersionDeliveryAttachmentFacts
	// Shared marks a representation meant for several deliveries or
	// recipients (PKG-VDELIV-041): an Attachment with RecipientLabel or
	// Purpose is then rejected. Recipients are told apart only by Host
	// delivery records, never by rewriting the representation.
	Shared bool
	// At is created_at of the descriptor/attachment and the UUIDv7 time.
	At time.Time
	// Entropy for representation_id/attachment_id; nil uses crypto/rand.
	Entropy io.Reader
	// ReservedIDs are further identities new IDs must not reuse.
	ReservedIDs []UUID
	// HostCommitted is the Host's witness, from its own committed-Version
	// record, that VersionID is on its Package's HEAD chain. It is consulted
	// only when the observation omits .packtell/HEAD; with HEAD present the
	// SDK proves membership itself and ignores this field.
	HostCommitted bool
}

// VersionDeliveryAttachmentFacts are the caller-selected optional fields of
// attachment.json; schema, attachment_id and created_at are allocated by the
// SDK. DeliveryID is the Host's delivery record identity (offline deliveries
// only); SenderProfile references the sender's public profile.
type VersionDeliveryAttachmentFacts struct {
	Title, Message, RecipientLabel, Purpose *string
	DeliveryID                              *DeliveryID
	SenderProfile                           *SenderProfile
}

// checkSharedAttachment applies the PKG-VDELIV-041 writer guard.
func checkSharedAttachment(facts *VersionDeliveryAttachmentFacts, shared bool) error {
	if shared && facts != nil && (facts.RecipientLabel != nil || facts.Purpose != nil) {
		return schemaError("a shared representation must not carry recipient_label or purpose")
	}
	return nil
}

// newDeliveryAttachment builds and schema-checks attachment.json bytes.
func newDeliveryAttachment(ctx context.Context, facts *VersionDeliveryAttachmentFacts, id UUID, createdAt string, l Limits) (VersionDeliveryAttachment, []byte, error) {
	a := VersionDeliveryAttachment{Schema: VersionDeliveryAttachmentSchema, AttachmentID: id, CreatedAt: createdAt, Title: facts.Title, Message: facts.Message, RecipientLabel: facts.RecipientLabel, Purpose: facts.Purpose, DeliveryID: facts.DeliveryID, SenderProfile: facts.SenderProfile}
	if err := validateOptionalValue(ctx, a.value(), l, 0); err != nil {
		return VersionDeliveryAttachment{}, nil, err
	}
	a, err := parseDeliveryAttachment(a.value())
	if err != nil {
		return VersionDeliveryAttachment{}, nil, err
	}
	b, err := CanonicalJSON(ctx, a.value(), l)
	if err != nil {
		return VersionDeliveryAttachment{}, nil, err
	}
	return a, b, nil
}

// VersionDeliveryPlan is a sealed, immutable plan of one single-version
// representation tree. Its control documents are held in memory; payload
// bytes stay in the source's verified committed objects and are re-hashed on
// every read. Source() feeds the plan to PublishDirectory or WriteZIP.
type VersionDeliveryPlan struct{ state *deliveryPlan }

type deliveryPlan struct {
	source SnapshotSource
	// inPlace: payload bytes are read at their payload paths of source (an
	// existing representation) instead of from committed objects.
	inPlace    bool
	l          Limits
	support    CapabilitySupport
	entries    []TreeEntry
	documents  map[string][]byte
	objects    map[string]ContentObjectRef // payload path -> committed object
	descriptor VersionDeliveryDescriptor
	digest     ContentID
	attachment *VersionDeliveryAttachment
	signatures []RepresentationSignature
	used       []UUID
}

func (p VersionDeliveryPlan) Descriptor() VersionDeliveryDescriptor {
	if p.state == nil {
		return VersionDeliveryDescriptor{}
	}
	d := p.state.descriptor
	d.VersionSignatureIDs = slices.Clone(d.VersionSignatureIDs)
	return d
}

// RepresentationDigest is what representation signatures sign and what a
// Host delivery record keeps with representation_id (PKG-VDELIV-062).
func (p VersionDeliveryPlan) RepresentationDigest() ContentID {
	if p.state == nil {
		return ""
	}
	return p.state.digest
}
func (p VersionDeliveryPlan) Attachment() *VersionDeliveryAttachment {
	if p.state == nil || p.state.attachment == nil {
		return nil
	}
	a := *p.state.attachment
	return &a
}
func (p VersionDeliveryPlan) RepresentationSignatures() []RepresentationSignature {
	if p.state == nil {
		return nil
	}
	return slices.Clone(p.state.signatures)
}

// Entries is the complete planned tree, sorted, without trailing slashes.
func (p VersionDeliveryPlan) Entries() []TreeEntry {
	if p.state == nil {
		return nil
	}
	return slices.Clone(p.state.entries)
}

// Documents returns copies of every planned .packtell/ file.
func (p VersionDeliveryPlan) Documents() map[string][]byte {
	out := map[string][]byte{}
	if p.state != nil {
		for k, v := range p.state.documents {
			out[k] = bytes.Clone(v)
		}
	}
	return out
}

// Source exposes the planned tree to the existing codecs. Each snapshot
// opens one snapshot of the original source for payload bytes; a payload
// stream fails with OBJECT_HASH_MISMATCH unless its bytes match the
// manifest ContentID and size. Pass VersionDeliverySupport() to the codec.
func (p VersionDeliveryPlan) Source() SnapshotSource { return deliverySource{p.state} }

type deliverySource struct{ p *deliveryPlan }

func (s deliverySource) BeginSnapshot(ctx context.Context) (TreeSnapshot, error) {
	if s.p == nil {
		return nil, schemaError("missing Version Delivery plan")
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
	return &deliverySnapshot{s.p, inner}, nil
}

// deliverySnapshot serves documents from the plan and payload from objects.
// inner is nil for the document-only self-check during planning.
type deliverySnapshot struct {
	p     *deliveryPlan
	inner TreeSnapshot
}

func (s *deliverySnapshot) List(ctx context.Context, max int) ([]TreeEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(s.p.entries) > max {
		return nil, protocolError(ReasonResourceLimit, "tree entry limit")
	}
	return slices.Clone(s.p.entries), nil
}
func (s *deliverySnapshot) Open(ctx context.Context, path string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b, ok := s.p.documents[path]; ok {
		return io.NopCloser(bytes.NewReader(bytes.Clone(b))), nil
	}
	ref, ok := s.p.objects[path]
	if !ok || s.inner == nil {
		return nil, fs.ErrNotExist
	}
	objectPath := path
	if !s.p.inPlace {
		var err error
		if objectPath, err = ref.ObjectPath(); err != nil {
			return nil, err
		}
	}
	r, err := s.inner.Open(ctx, objectPath)
	if err != nil {
		if r != nil {
			err = errors.Join(err, r.Close())
		}
		return nil, err
	}
	if r == nil {
		return nil, protocolError(ReasonMissingObject, "committed object is unavailable")
	}
	return &verifiedObjectReader{r: r, limited: io.LimitReader(r, ref.Size+1), hash: sha256.New(), ref: ref}, nil
}
func (s *deliverySnapshot) CheckStable(ctx context.Context) error {
	if s.inner == nil {
		return ctx.Err()
	}
	return s.inner.CheckStable(ctx)
}
func (s *deliverySnapshot) Close() error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

// verifiedObjectReader never ends successfully with bytes that disagree
// with the committed ContentID and size.
type verifiedObjectReader struct {
	r       io.ReadCloser
	limited io.Reader
	hash    interface {
		io.Writer
		Sum([]byte) []byte
	}
	ref ContentObjectRef
	n   int64
}

func (v *verifiedObjectReader) Read(p []byte) (int, error) {
	n, err := v.limited.Read(p)
	v.n += int64(n)
	_, _ = v.hash.Write(p[:n])
	if err == io.EOF && (v.n != v.ref.Size || ContentID("sha256:"+hex.EncodeToString(v.hash.Sum(nil))) != v.ref.ContentID) {
		return n, protocolError(ReasonObjectHashMismatch, "committed object bytes or size disagree")
	}
	return n, err
}
func (v *verifiedObjectReader) Close() error { return v.r.Close() }

// PlanVersionDelivery plans a single-version representation of one
// committed Version (PKG-VDELIV-080). source is a Host observation in Package
// layout containing .packtell/package.json,
// .packtell/versions/<id>/{version,manifest}.json, the committed objects its
// manifest references and any selected .packtell/verification/versions/<id>/
// envelopes. The target must be committed (PKG-VDELIV-001/080): when the
// observation carries .packtell/HEAD, the SDK reads the Root and every
// Version document (never another Version's objects, memory, history or
// evidence) and refuses a Version that is not on the HEAD chain; a scoped
// observation without HEAD is accepted only with request.HostCommitted. The
// SDK verifies the documents, the subject, the sealed context, every
// referenced object and every selected VersionSignature, and copies documents
// with their original bytes. Only the target's documents, objects and
// selected envelopes enter the plan. Every listed path is preflighted, so a
// scoped observation avoids failures from unrelated Working Tree paths. The
// plan writes nothing and makes no signature.
func PlanVersionDelivery(ctx context.Context, source SnapshotSource, request VersionDeliveryRequest, l Limits, support CapabilitySupport) (out VersionDeliveryPlan, err error) {
	if err = l.Validate(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if source == nil {
		return out, schemaError("missing Version Delivery source")
	}
	if err = UUID(request.VersionID).Validate(); err != nil {
		return out, err
	}
	createdAt, err := Timestamp(request.At)
	if err != nil {
		return out, err
	}
	if err = checkSharedAttachment(request.Attachment, request.Shared); err != nil {
		return out, err
	}
	support = withDeliverySupport(support)
	snapshot, err := source.BeginSnapshot(ctx)
	if err != nil {
		if snapshot != nil {
			err = errors.Join(err, snapshot.Close())
		}
		return out, err
	}
	if snapshot == nil {
		return out, schemaError("missing Version Delivery observation")
	}
	defer func() {
		err = errors.Join(err, snapshot.Close())
		if err != nil {
			out = VersionDeliveryPlan{}
		}
	}()
	raw, err := snapshot.List(ctx, l.MaxEntries)
	if err != nil {
		return out, err
	}
	listed, err := PreflightTree(ctx, raw, l)
	if err != nil {
		return out, err
	}
	nodes := map[string]TreeEntry{}
	for _, e := range listed {
		nodes[e.Path] = e
	}
	if err = checkDeliveryTargetCommitted(ctx, snapshot, nodes, request, l, support); err != nil {
		return out, err
	}
	p := &deliveryPlan{source: source, l: l, support: support, documents: map[string][]byte{}, objects: map[string]ContentObjectRef{}}
	dir := ".packtell/versions/" + string(request.VersionID)
	for _, path := range []string{".packtell/package.json", dir + "/version.json", dir + "/manifest.json"} {
		if p.documents[path], err = readRootBytes(ctx, snapshot, nodes, path, l.MaxJSONBytes); err != nil {
			return out, err
		}
	}
	pkg, err := ReadPackage(ctx, bytes.NewReader(p.documents[".packtell/package.json"]), l)
	if err != nil {
		return out, err
	}
	v, err := ReadVersion(ctx, bytes.NewReader(p.documents[dir+"/version.json"]), l, support)
	if err != nil {
		return out, err
	}
	m, err := ReadManifest(ctx, bytes.NewReader(p.documents[dir+"/manifest.json"]), l)
	if err != nil {
		return out, err
	}
	if v.PackageID != pkg.PackageID || m.PackageID != pkg.PackageID || v.VersionID != request.VersionID || m.VersionID != request.VersionID {
		return out, schemaError("Version document/path/Package IDs disagree")
	}
	subject, subjectDigest, err := DeriveVersionSubject(ctx, pkg, v, m, l, support)
	if err != nil {
		return out, err
	}
	if _, _, err = ReadSealedContext(ctx, v, m, l); err != nil {
		return out, err
	}
	// Every referenced object is hashed before anything is planned.
	paths, err := m.Paths(ctx, l)
	if err != nil {
		return out, err
	}
	planned := []TreeEntry{}
	verified := map[ContentID]bool{}
	for _, e := range m.Entries {
		path := paths[e.ID()]
		if e.Kind == "folder" {
			planned = append(planned, TreeEntry{Path: path, Kind: "directory"})
			continue
		}
		ref := ContentObjectRef{e.ContentID, e.Size}
		p.objects[path] = ref
		planned = append(planned, TreeEntry{Path: path, Kind: "file", Size: e.Size})
		if verified[e.ContentID] {
			continue
		}
		verified[e.ContentID] = true
		if err = verifyCommittedObject(ctx, snapshot, nodes, ref, l); err != nil {
			return out, err
		}
	}
	used := []UUID{UUID(pkg.PackageID), UUID(v.VersionID)}
	for _, e := range m.Entries {
		used = append(used, e.ID())
	}
	signatureIDs := slices.Clone(request.VersionSignatures)
	slices.Sort(signatureIDs)
	if len(slices.Compact(slices.Clone(signatureIDs))) != len(signatureIDs) {
		return out, schemaError("VersionSignature selected twice")
	}
	if len(signatureIDs) != 0 && !declaredVersionSigning(v.RequiredCapabilities, v.OptionalCapabilities) {
		return out, schemaError("selected Version omits the signature capability")
	}
	for _, sid := range signatureIDs {
		if err = UUID(sid).Validate(); err != nil {
			return out, err
		}
		path := ".packtell/verification/versions/" + string(v.VersionID) + "/" + string(sid) + ".json"
		b, err := readRootBytes(ctx, snapshot, nodes, path, l.MaxJSONBytes)
		if err != nil {
			return out, err
		}
		envelope, err := ReadVersionSignature(ctx, bytes.NewReader(b), l)
		if err != nil {
			return out, err
		}
		if envelope.SignatureID != sid || slices.Contains(used, UUID(sid)) {
			return out, protocolError(ReasonBadSignature, "selected VersionSignature identity disagrees")
		}
		if _, err = verifySignature(ctx, pkg.PackageID, v.VersionID, subjectDigest, envelope, l, nil); err != nil {
			return out, err
		}
		p.documents[path] = b
		used = append(used, UUID(sid))
	}
	if err = snapshot.CheckStable(ctx); err != nil {
		return out, err
	}
	generator, err := NewIDGenerator(request.Entropy, append(slices.Clone(used), request.ReservedIDs...))
	if err != nil {
		return out, err
	}
	representationID, err := generator.Generate(ctx, request.At)
	if err != nil {
		return out, err
	}
	used = append(used, representationID)
	if request.Attachment != nil {
		id, err := generator.Generate(ctx, request.At)
		if err != nil {
			return out, err
		}
		used = append(used, id)
		a, b, err := newDeliveryAttachment(ctx, request.Attachment, id, createdAt, l)
		if err != nil {
			return out, err
		}
		p.attachment = &a
		p.documents[deliveryDir+"/attachment.json"] = b
	}
	p.descriptor = VersionDeliveryDescriptor{Schema: VersionDeliveryDomain, RepresentationID: RepresentationID(representationID), Scope: deliveryScope, PackageID: pkg.PackageID, VersionID: v.VersionID, VersionSubjectDigest: subjectDigest, ManifestDigest: subject.ManifestDigest, ContentCommitment: subject.ContentCommitment, PayloadCarrier: deliveryCarrier, VersionSignatureIDs: signatureIDs, CreatedAt: createdAt}
	if p.digest, err = RepresentationDigest(ctx, p.descriptor, l); err != nil {
		return out, err
	}
	if p.documents[deliveryDir+"/representation.json"], err = CanonicalJSON(ctx, p.descriptor.value(), l); err != nil {
		return out, err
	}
	if p.documents[".packtell/format.json"], err = deliveryFormat(ctx, v, len(signatureIDs) != 0, l, support); err != nil {
		return out, err
	}
	if p.documents[".packtell/HEAD"], err = HEAD(v.VersionID).Bytes(); err != nil {
		return out, err
	}
	p.used = used
	if err = p.seal(ctx, planned); err != nil {
		return out, err
	}
	return VersionDeliveryPlan{p}, nil
}

// checkDeliveryTargetCommitted refuses an uncommitted target, such as a
// complete Version directory left by an interrupted commit or a detached one.
func checkDeliveryTargetCommitted(ctx context.Context, source TreeReader, nodes map[string]TreeEntry, request VersionDeliveryRequest, l Limits, support CapabilitySupport) error {
	if e, ok := nodes[".packtell/HEAD"]; !ok || e.Kind != "file" {
		if !request.HostCommitted {
			return schemaError("observation omits HEAD and the Host did not vouch that the Version is committed")
		}
		return nil
	}
	root, err := readRoot(ctx, source, l, support)
	if err == nil && root.delivery {
		err = ErrVersionDeliveryInput
	}
	if err != nil {
		return err
	}
	h, err := readHistory(ctx, source, root, l, support)
	if err != nil {
		return err
	}
	for _, v := range h.Versions {
		if v.Version.VersionID == request.VersionID {
			return nil
		}
	}
	return protocolError(ReasonMissingParent, "requested Version is not on the committed HEAD chain")
}

func verifyCommittedObject(ctx context.Context, source TreeReader, nodes map[string]TreeEntry, ref ContentObjectRef, l Limits) error {
	path, err := ref.ObjectPath()
	if err != nil {
		return err
	}
	if e, ok := nodes[path]; !ok || e.Kind != "file" {
		return protocolError(ReasonMissingObject, "committed object is unavailable")
	}
	r, err := source.Open(ctx, path)
	if err != nil {
		if r != nil {
			err = errors.Join(err, r.Close())
		}
		if errors.Is(err, fs.ErrNotExist) && ctx.Err() == nil {
			return protocolError(ReasonMissingObject, "committed object is unavailable")
		}
		return err
	}
	if r == nil {
		return protocolError(ReasonMissingObject, "committed object is unavailable")
	}
	return errors.Join(CopyVerifiedContent(ctx, io.Discard, r, ref.ContentID, ref.Size, l), r.Close())
}

// deliveryFormat is format.json of PKG-VDELIV-010: the delivery profile only,
// every required capability frozen in the Version plus the delivery
// capability, the Version's optional capabilities (and version-signature
// when VersionSignatures are included) and the namespace declaration.
func deliveryFormat(ctx context.Context, v Version, signed bool, l Limits, support CapabilitySupport) ([]byte, error) {
	required := append(slices.Clone(v.RequiredCapabilities), CapabilityContentSHA256, CapabilityLinearHistory, CapabilityVersionDelivery)
	slices.Sort(required)
	required = slices.Compact(required)
	optional := slices.Clone(v.OptionalCapabilities)
	if signed {
		optional = append(optional, CapabilityVersionSignature)
	}
	optional = slices.DeleteFunc(optional, func(c string) bool { return slices.Contains(required, c) })
	slices.Sort(optional)
	optional = slices.Compact(optional)
	asAny := func(a []string) []any {
		out := make([]any, 0, len(a))
		for _, s := range a {
			out = append(out, s)
		}
		return out
	}
	f := map[string]any{"schema": "orbifabric.package.format.v2", "protocol": Protocol, "protocol_version": ProtocolVersion, "tree_profile": TreeProfile, "profiles": []any{ProfileVersionDelivery}, "required_capabilities": asAny(required), "optional_capabilities": asAny(optional), "extensions": []any{map[string]any{"namespace": VersionDeliveryNamespace, "required_capability": CapabilityVersionDelivery}}}
	b, err := CanonicalJSON(ctx, f, l)
	if err != nil {
		return nil, err
	}
	if _, _, err = ReadFormat(ctx, bytes.NewReader(b), l, support); err != nil {
		return nil, err
	}
	return b, nil
}

// seal fixes the planned entries and re-reads the planned control tree
// through the chapter 12 reader up to descriptor binding.
func (p *deliveryPlan) seal(ctx context.Context, payload []TreeEntry) error {
	entries := slices.Clone(payload)
	for path, b := range p.documents {
		entries = append(entries, TreeEntry{Path: path, Kind: "file", Size: int64(len(b))})
	}
	var err error
	if p.entries, err = PreflightTree(ctx, entries, p.l); err != nil {
		return err
	}
	check := &deliverySnapshot{p: p}
	root, err := readRoot(ctx, check, p.l, p.support)
	if err != nil {
		return err
	}
	if !root.delivery {
		return ErrNotVersionDelivery
	}
	r, err := readDelivery(ctx, check, root, p.l, p.support)
	if err != nil {
		return err
	}
	if r.d.RepresentationDigest != p.digest {
		return protocolError(ReasonRepresentationBinding, "planned descriptor does not read back")
	}
	if want := (p.attachment != nil); want != (r.d.AttachmentState == AttachmentPresentUnsigned) || !want && r.d.AttachmentState != AttachmentAbsent {
		return schemaError("planned attachment does not read back")
	}
	return nil
}

// SignVersionDeliveryRequest pins one explicitly selected signer exactly as
// SignVersionRequest does; the selected signer is never replaced on failure.
type SignVersionDeliveryRequest struct {
	At                  time.Time
	KeyID               string
	SignerType          string // local_device | orbifabric_official
	PublicKey           []byte
	OfficialProfileID   string
	OfficialEnvironment string
	// Entropy for the signature_id; nil uses crypto/rand.
	Entropy io.Reader
}

// SignVersionDelivery signs the plan's representation digest with one
// explicitly selected signer through the existing Signer port, verifies the
// response with strict Ed25519 and returns a new plan that also carries the
// envelope at signatures/<signature_id>.json. The input plan is unchanged.
// There is no fallback to another signer and no VersionSignature is made.
func SignVersionDelivery(ctx context.Context, plan VersionDeliveryPlan, signer Signer, request SignVersionDeliveryRequest) (VersionDeliveryPlan, RepresentationSignature, error) {
	p := plan.state
	fail := func(err error) (VersionDeliveryPlan, RepresentationSignature, error) {
		return VersionDeliveryPlan{}, RepresentationSignature{}, err
	}
	if p == nil {
		return fail(schemaError("missing Version Delivery plan"))
	}
	l := p.l
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	at, err := Timestamp(request.At)
	if err != nil {
		return fail(err)
	}
	if !containsText([]string{"local_device", "orbifabric_official"}, request.SignerType) || len(request.PublicKey) != 32 || !utf8.ValidString(request.KeyID) || utf8.RuneCountInString(request.KeyID) < 1 || utf8.RuneCountInString(request.KeyID) > 256 {
		return fail(schemaError("invalid selected signing request"))
	}
	if request.SignerType == "orbifabric_official" {
		if request.OfficialProfileID == "" || !containsText([]string{"development", "test", "production"}, request.OfficialEnvironment) || !utf8.ValidString(request.OfficialProfileID) {
			return fail(schemaError("official selection needs profile/environment"))
		}
	} else if request.OfficialProfileID != "" || request.OfficialEnvironment != "" {
		return fail(schemaError("local selection carries official pins"))
	}
	if int64(len(request.OfficialProfileID)) > l.MaxJSONBytes {
		return fail(protocolError(ReasonResourceLimit, "selected profile byte policy"))
	}
	if signer == nil {
		return fail(schemaError("missing selected signer"))
	}
	selectedKey := bytes.Clone(request.PublicKey)
	if err = strict25519.CheckPublicKey(ctx, selectedKey); err != nil {
		if errors.Is(err, strict25519.ErrInvalid) {
			return fail(protocolError(ReasonBadSignature, "invalid selected signing public key"))
		}
		return fail(err)
	}
	generator, err := NewIDGenerator(request.Entropy, p.used)
	if err != nil {
		return fail(err)
	}
	id, err := generator.Generate(ctx, request.At)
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
	if profile.SignerType != request.SignerType || !bytes.Equal(profile.PublicKey, selectedKey) {
		return fail(protocolError(ReasonBadSignature, "selected signer changed type or public key"))
	}
	var official *OfficialSignerFacts
	if profile.SignerType == "orbifabric_official" {
		if int64(len(profile.Official)) > l.MaxJSONBytes {
			return fail(protocolError(ReasonResourceLimit, "official profile byte policy"))
		}
		value, err := ReadProtocolJSON(ctx, bytes.NewReader(profile.Official), l)
		if err != nil {
			return fail(err)
		}
		if official, err = parseOfficial(value); err != nil {
			return fail(err)
		}
		if official.Environment != request.OfficialEnvironment || official.ProfileID != request.OfficialProfileID {
			return fail(protocolError(ReasonBadSignature, "selected official environment/profile changed"))
		}
	} else if len(profile.Official) != 0 {
		return fail(schemaError("local signer carries official facts"))
	}
	d := p.descriptor
	envelope := RepresentationSignature{Schema: VersionDeliverySignatureDomain, SignatureID: SignatureID(id), RepresentationID: d.RepresentationID, PackageID: d.PackageID, VersionID: d.VersionID, RepresentationDigest: p.digest, SignerType: request.SignerType, KeyID: request.KeyID, Algorithm: "ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(selectedKey), Fingerprint: ContentIDForBytes(selectedKey), SignedAt: at, Official: official}
	input, err := RepresentationSigningInput(ctx, envelope, l)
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
	if err = VerifyEd25519Strict(ctx, selectedKey, input, bytes.Clone(signature), l); err != nil {
		return fail(err)
	}
	envelope.Signature = base64.RawURLEncoding.EncodeToString(signature)
	b, err := CanonicalJSON(ctx, envelope.value(true), l)
	if err != nil {
		return fail(err)
	}
	next := *p
	next.documents = maps.Clone(p.documents)
	next.documents[deliveryDir+"/signatures/"+string(id)+".json"] = b
	next.signatures = append(slices.Clone(p.signatures), envelope)
	next.used = append(slices.Clone(p.used), id)
	payload := []TreeEntry{}
	for _, e := range p.entries {
		if e.Path != ".packtell" && !strings.HasPrefix(e.Path, ".packtell/") {
			payload = append(payload, e)
		}
	}
	if err = next.seal(ctx, payload); err != nil {
		return fail(err)
	}
	if item, err := verifyRepresentationSignature(ctx, d, p.digest, SignatureID(id), envelope, l, nil); err != nil || item.State != SignatureValid {
		return fail(errors.Join(err, protocolError(ReasonBadSignature, "representation signature does not verify")))
	}
	return VersionDeliveryPlan{&next}, envelope, nil
}

// VersionDeliveryAttachmentRewrite selects the new unsigned attachment.json
// of an existing representation.
type VersionDeliveryAttachmentRewrite struct {
	// Attachment becomes the new attachment.json; nil removes it.
	Attachment *VersionDeliveryAttachmentFacts
	// Shared applies the PKG-VDELIV-041 guard of VersionDeliveryRequest.
	Shared bool
	// At is created_at of the new attachment and the time of its new
	// attachment_id. Unused when Attachment is nil.
	At time.Time
	// Entropy for the attachment_id; nil uses crypto/rand.
	Entropy io.Reader
	// ReservedIDs are further identities the new attachment_id must not reuse.
	ReservedIDs []UUID
}

// RewriteVersionDeliveryAttachment plans the same representation with only
// attachment.json replaced or removed (PKG-VDELIV-040/081): for example a new
// note for another delivery of an already signed artifact. source is an
// existing representation: NewZIPSource over an earlier artifact, a Directory
// or plan.Source(). It must be an exact delivery with no invalid
// VersionSignature or representation signature, as the codecs require; an
// INVALID attachment in the source does not matter and is replaced. The
// descriptor, representation digest, every signature, every other control
// document and the payload are reused byte for byte; nothing is re-signed and
// no Signer is involved. The returned plan feeds WriteZIP/PublishDirectory with
// VersionDeliverySupport(): the new artifact keeps representation_id,
// representation_digest and every signature, while its artifact digest
// changes. Payload bytes are re-read from source and re-hashed on every write.
// support is extended with the delivery capability (CompleteSupport when it
// names none).
func RewriteVersionDeliveryAttachment(ctx context.Context, source SnapshotSource, request VersionDeliveryAttachmentRewrite, l Limits, support CapabilitySupport) (out VersionDeliveryPlan, err error) {
	if err = l.Validate(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if source == nil {
		return out, schemaError("missing Version Delivery source")
	}
	var createdAt string
	if request.Attachment != nil {
		if createdAt, err = Timestamp(request.At); err != nil {
			return out, err
		}
	}
	if err = checkSharedAttachment(request.Attachment, request.Shared); err != nil {
		return out, err
	}
	if len(support.Capabilities) == 0 {
		support = CompleteSupport()
	}
	support = withDeliverySupport(support)
	snapshot, err := source.BeginSnapshot(ctx)
	if err != nil {
		if snapshot != nil {
			err = errors.Join(err, snapshot.Close())
		}
		return out, err
	}
	if snapshot == nil {
		return out, schemaError("missing Version Delivery observation")
	}
	defer func() {
		err = errors.Join(err, snapshot.Close())
		if err != nil {
			out = VersionDeliveryPlan{}
		}
	}()
	root, err := readRoot(ctx, snapshot, l, support)
	if err != nil {
		return out, err
	}
	if !root.delivery {
		return out, ErrNotVersionDelivery
	}
	r, err := readExactDelivery(ctx, snapshot, root, l, support)
	if err != nil {
		return out, err
	}
	d := r.d
	p := &deliveryPlan{source: source, inPlace: true, l: l, support: support, documents: map[string][]byte{}, objects: map[string]ContentObjectRef{}, descriptor: d.Descriptor, digest: d.RepresentationDigest}
	nodes := map[string]TreeEntry{}
	for _, e := range d.Entries {
		nodes[e.Path] = e
	}
	attachmentPath := deliveryDir + "/attachment.json"
	for _, e := range d.Entries {
		if e.Kind != "file" || !strings.HasPrefix(e.Path, ".packtell/") || e.Path == attachmentPath {
			continue
		}
		if p.documents[e.Path], err = readRootBytes(ctx, snapshot, nodes, e.Path, l.MaxJSONBytes); err != nil {
			return out, err
		}
	}
	paths, err := d.Manifest.Paths(ctx, l)
	if err != nil {
		return out, err
	}
	planned := []TreeEntry{}
	used := []UUID{UUID(d.Package.PackageID), UUID(d.Version.VersionID), UUID(d.Descriptor.RepresentationID)}
	for _, e := range d.Manifest.Entries {
		used = append(used, e.ID())
		path := paths[e.ID()]
		if e.Kind == "folder" {
			planned = append(planned, TreeEntry{Path: path, Kind: "directory"})
			continue
		}
		p.objects[path] = ContentObjectRef{e.ContentID, e.Size}
		planned = append(planned, TreeEntry{Path: path, Kind: "file", Size: e.Size})
	}
	for _, id := range d.Descriptor.VersionSignatureIDs {
		used = append(used, UUID(id))
	}
	for _, s := range r.repSigs {
		used = append(used, UUID(s.id))
		p.signatures = append(p.signatures, s.envelope)
	}
	if err = snapshot.CheckStable(ctx); err != nil {
		return out, err
	}
	if request.Attachment != nil {
		generator, err := NewIDGenerator(request.Entropy, append(slices.Clone(used), request.ReservedIDs...))
		if err != nil {
			return out, err
		}
		id, err := generator.Generate(ctx, request.At)
		if err != nil {
			return out, err
		}
		used = append(used, id)
		a, b, err := newDeliveryAttachment(ctx, request.Attachment, id, createdAt, l)
		if err != nil {
			return out, err
		}
		p.attachment = &a
		p.documents[attachmentPath] = b
	}
	p.used = used
	if err = p.seal(ctx, planned); err != nil {
		return out, err
	}
	return VersionDeliveryPlan{p}, nil
}
