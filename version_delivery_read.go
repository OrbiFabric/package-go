// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// ErrNotVersionDelivery: ReadVersionDelivery was given a recognized input that
// does not declare the single-version delivery capability.
var ErrNotVersionDelivery = errors.New("input is not a single-version delivery representation")

// VersionDelivery is the read model of one single-version representation
// after its declarations, exact tree, namespace schemas, sealed context and
// descriptor binding passed (PKG-VDELIV-010..032, 050..052). It makes no
// claim about payload bytes or signatures; see VerifyVersionDelivery. Package
// and Version identities are the source's; they are not the receiver's.
type VersionDelivery struct {
	Format               Format
	Package              Package
	HEAD                 HEAD
	Version              Version
	Manifest             Manifest
	Subject              VersionSubject
	SubjectDigest        ContentID
	Descriptor           VersionDeliveryDescriptor
	RepresentationDigest ContentID
	// Attachment is the unsigned attachment.json when AttachmentState is
	// PRESENT_UNSIGNED, otherwise nil. It is delivery material outside every
	// signature and never part of the frozen Version (PKG-VDELIV-040/073).
	Attachment         *VersionDeliveryAttachment
	AttachmentState    AttachmentState
	SealedContext      *SealedContext
	SealedContextState SealedContextState
	// Entries is the whole preflighted tree, control and payload.
	Entries []TreeEntry
}

// PayloadComparison is the item-by-item root payload versus target manifest
// comparison (PKG-VDELIV-023/070). Paths have no trailing slash.
type PayloadComparison struct {
	State     PayloadState
	Integrity IntegrityState
	Missing   []string // manifest entries absent or of another kind
	Altered   []string // manifest files whose size or ContentID differs
	Extra     []string // payload entries the manifest does not name
}

// VersionDeliveryVerification retains the per-item observations behind the
// Version Delivery result dimensions of one verified representation.
type VersionDeliveryVerification struct {
	Delivery                 VersionDelivery
	Payload                  PayloadComparison
	VersionSignatures        SignatureVerification
	RepresentationSignatures SignatureVerification
}

// ExactDelivery is the PKG-VDELIV-072 acceptance of an exact single-version
// delivery: recognized, structurally valid, SINGLE_VERSION, committed
// integrity VALID, payload EXACT and no INVALID dimension other than the
// unsigned attachment (PKG-VDELIV-073). A verification
// interrupted before its representation signatures were evaluated (for
// example by a trust-policy error) is not accepted.
func (r Result) ExactDelivery() bool {
	if r.Recognition != Recognized || r.Structure != StructureValid || r.Representation != RepresentationSingleVersion || r.CommittedIntegrity != IntegrityValid || r.VersionPayload != PayloadExact || r.RepresentationSignature == SignatureNotChecked {
		return false
	}
	for _, s := range []string{string(r.HistoryCompleteness), string(r.Signature), string(r.Evidence), string(r.RepresentationSignature), string(r.SealedContext)} {
		if s == "INVALID" {
			return false
		}
	}
	return true
}

// FormalDelivery additionally requires a VALID representation signature. An
// artifact without one is an unsigned copy (PKG-VDELIV-062/063).
func (r Result) FormalDelivery() bool {
	return r.ExactDelivery() && r.RepresentationSignature == SignatureValid
}

func withDeliverySupport(s CapabilitySupport) CapabilitySupport {
	out := CapabilitySupport{Capabilities: slices.Clone(s.Capabilities), Profiles: slices.Clone(s.Profiles)}
	if !containsText(out.Capabilities, CapabilityVersionDelivery) {
		out.Capabilities = append(out.Capabilities, CapabilityVersionDelivery)
	}
	if !containsText(out.Profiles, ProfileVersionDelivery) {
		out.Profiles = append(out.Profiles, ProfileVersionDelivery)
	}
	return out
}

// ReadVersionDelivery reads one representation through descriptor binding.
// The given support (CompleteSupport when empty) is extended with the
// delivery capability and profile.
// A full-history input returns ErrNotVersionDelivery.
func ReadVersionDelivery(ctx context.Context, source TreeReader, l Limits, support CapabilitySupport) (VersionDelivery, error) {
	if len(support.Capabilities) == 0 {
		support = CompleteSupport()
	}
	support = withDeliverySupport(support)
	root, err := readRoot(ctx, source, l, support)
	if err != nil {
		return VersionDelivery{}, err
	}
	if !root.delivery {
		return VersionDelivery{}, ErrNotVersionDelivery
	}
	r, err := readDelivery(ctx, source, root, l, support)
	if err != nil {
		return VersionDelivery{}, err
	}
	return r.d, nil
}

// VerifyVersionDelivery is Verify with the delivery capability and profile
// added to options.Support (CompleteSupport when it names no capability). A single-version input reports the chapter 12
// dimensions; a full-history input reports COMPLETE_PACKAGE and otherwise the
// unchanged Package result. Use Result.ExactDelivery / FormalDelivery.
func VerifyVersionDelivery(ctx context.Context, source SnapshotSource, l Limits, options VerificationOptions) (Verification, error) {
	if len(options.Support.Capabilities) == 0 {
		options.Support = CompleteSupport()
	}
	options.Support = withDeliverySupport(options.Support)
	return Verify(ctx, source, l, options)
}

type deliveryStage int

const (
	stageDeclared deliveryStage = iota
	stageTree
	stageNamespace
	stageSealed
	stageBinding
	stageBound
)

type deliveryRepSig struct {
	path     string
	id       SignatureID
	envelope RepresentationSignature
	parseErr error // BAD_SIGNATURE-class parse failure, reported per item
}

type deliveryRead struct {
	d                VersionDelivery
	stage            deliveryStage
	namespaceInvalid bool
	versionSigs      []string // VersionSignature file paths, sorted
	repSigs          []deliveryRepSig
}

func invalidRepresentation(detail string) error {
	return protocolError(ReasonInvalidRepresentation, detail)
}

// allowedDeliveryControl is the exact .packtell/ tree of PKG-VDELIV-020/021.
func allowedDeliveryControl(p, kind string, head HEAD) bool {
	if p == ".packtell" {
		return kind == "directory"
	}
	rel := strings.TrimPrefix(p, ".packtell/")
	h := string(head)
	ns := "extensions/" + VersionDeliveryNamespace
	if rel == "objects" || strings.HasPrefix(rel, "objects/") {
		return kind == "directory"
	}
	switch rel {
	case "versions", "versions/" + h, "verification", "verification/versions", "verification/versions/" + h, "extensions", ns, ns + "/signatures":
		return kind == "directory"
	case "format.json", "package.json", "HEAD", "versions/" + h + "/version.json", "versions/" + h + "/manifest.json", ns + "/representation.json", ns + "/attachment.json":
		return kind == "file"
	}
	for _, prefix := range []string{"verification/versions/" + h + "/", ns + "/signatures/"} {
		if name, ok := strings.CutPrefix(rel, prefix); ok {
			id, json := strings.CutSuffix(name, ".json")
			return kind == "file" && json && validUUID(id)
		}
	}
	return false
}

// readDelivery applies the PKG-VDELIV-072 order after recognition:
// declarations and HEAD, exact tree, namespace schemas, sealed context and
// descriptor binding. r.stage tells the caller how far evaluation reached.
func readDelivery(ctx context.Context, source TreeReader, root RootInspection, l Limits, support CapabilitySupport) (r deliveryRead, err error) {
	r.d.Format = root.Format
	r.d.Entries = slices.Clone(root.Entries)
	nodes := map[string]TreeEntry{}
	for _, e := range root.Entries {
		nodes[e.Path] = e
	}
	if e, ok := nodes[".packtell/HEAD"]; !ok || e.Kind != "file" {
		return r, invalidRepresentation("HEAD is absent")
	}
	rc, err := source.Open(ctx, ".packtell/HEAD")
	if err != nil {
		if rc != nil {
			err = errors.Join(err, rc.Close())
		}
		return r, err
	}
	if rc == nil {
		return r, schemaError("missing HEAD stream")
	}
	head, err := ReadHEAD(ctx, rc)
	if closeErr := rc.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return r, err
	}
	if head == UnbornHEAD {
		return r, invalidRepresentation("a single-version representation needs a committed HEAD")
	}
	r.d.HEAD = head
	r.stage = stageTree
	dir := ".packtell/versions/" + string(head)
	for _, e := range root.Entries {
		if (e.Path == ".packtell" || strings.HasPrefix(e.Path, ".packtell/")) && !allowedDeliveryControl(e.Path, e.Kind, head) {
			return r, invalidRepresentation("path outside the exact single-version tree")
		}
		if e.Kind == "file" && strings.HasPrefix(e.Path, ".packtell/verification/") {
			r.versionSigs = append(r.versionSigs, e.Path)
		}
	}
	for _, p := range []string{".packtell/format.json", ".packtell/package.json", dir + "/version.json", dir + "/manifest.json", deliveryDir + "/representation.json"} {
		if e, ok := nodes[p]; !ok || e.Kind != "file" {
			return r, invalidRepresentation("required single-version file is absent")
		}
	}
	b, err := readRootBytes(ctx, source, nodes, ".packtell/package.json", l.MaxJSONBytes)
	if err != nil {
		return r, err
	}
	if r.d.Package, err = ReadPackage(ctx, bytes.NewReader(b), l); err != nil {
		return r, err
	}
	if b, err = readRootBytes(ctx, source, nodes, dir+"/version.json", l.MaxJSONBytes); err != nil {
		return r, err
	}
	if r.d.Version, err = ReadVersion(ctx, bytes.NewReader(b), l, support); err != nil {
		return r, err
	}
	if b, err = readRootBytes(ctx, source, nodes, dir+"/manifest.json", l.MaxJSONBytes); err != nil {
		return r, err
	}
	if r.d.Manifest, err = ReadManifest(ctx, bytes.NewReader(b), l); err != nil {
		return r, err
	}
	v, m, pid := r.d.Version, r.d.Manifest, r.d.Package.PackageID
	if v.PackageID != pid || m.PackageID != pid || v.VersionID != VersionID(head) || m.VersionID != VersionID(head) {
		return r, schemaError("HEAD document/path/Package IDs disagree")
	}
	if _, err = m.Paths(ctx, l); err != nil {
		return r, err
	}
	for _, capability := range v.RequiredCapabilities {
		if !containsText(r.d.Format.RequiredCapabilities, capability) {
			return r, invalidRepresentation("format omits a required capability frozen in the Version")
		}
	}
	if len(r.versionSigs) != 0 && !declaredVersionSigning(r.d.Format.RequiredCapabilities, r.d.Format.OptionalCapabilities) {
		return r, invalidRepresentation("included VersionSignatures without the version-signature capability")
	}
	r.stage = stageNamespace
	namespace := func(path string) (any, error) {
		b, err := readRootBytes(ctx, source, nodes, path, l.MaxJSONBytes)
		if err != nil {
			return nil, err
		}
		v, err := ReadProtocolJSON(ctx, bytes.NewReader(b), l)
		if err == nil {
			err = validateOptionalValue(ctx, v, l, 0)
		}
		return v, err
	}
	schemaFailure := func(err error) error {
		var p *ProtocolError
		if errors.As(err, &p) && p.Code == ReasonInvalidSchema {
			r.namespaceInvalid = true
		}
		return err
	}
	value, err := namespace(deliveryDir + "/representation.json")
	if err == nil {
		r.d.Descriptor, err = parseDeliveryDescriptor(value)
	}
	if err != nil {
		return r, schemaFailure(err)
	}
	for _, e := range root.Entries {
		name, ok := strings.CutPrefix(e.Path, deliveryDir+"/signatures/")
		if !ok || e.Kind != "file" {
			continue
		}
		value, err = namespace(e.Path)
		if err != nil {
			return r, schemaFailure(err)
		}
		item := deliveryRepSig{path: e.Path, id: SignatureID(strings.TrimSuffix(name, ".json"))}
		item.envelope, item.parseErr = parseRepresentationSignature(value)
		var p *ProtocolError
		if item.parseErr != nil && (!errors.As(item.parseErr, &p) || p.Code != ReasonBadSignature) {
			return r, schemaFailure(item.parseErr)
		}
		r.repSigs = append(r.repSigs, item)
	}
	r.stage = stageSealed
	r.d.SealedContext, r.d.SealedContextState, err = ReadSealedContext(ctx, v, m, l)
	if err != nil {
		return r, err
	}
	r.stage = stageBinding
	if r.d.Subject, r.d.SubjectDigest, err = DeriveVersionSubject(ctx, r.d.Package, v, m, l, support); err != nil {
		return r, err
	}
	if r.d.RepresentationDigest, err = RepresentationDigest(ctx, r.d.Descriptor, l); err != nil {
		return r, err
	}
	present := []SignatureID{}
	for _, p := range r.versionSigs {
		present = append(present, SignatureID(strings.TrimSuffix(p[strings.LastIndexByte(p, '/')+1:], ".json")))
	}
	slices.Sort(present)
	d := r.d.Descriptor
	if d.PackageID != pid || d.VersionID != VersionID(head) || d.VersionSubjectDigest != r.d.SubjectDigest || d.ManifestDigest != r.d.Subject.ManifestDigest || d.ContentCommitment != r.d.Subject.ContentCommitment || !slices.Equal(d.VersionSignatureIDs, present) {
		return r, protocolError(ReasonRepresentationBinding, "representation descriptor disagrees with the delivered Version")
	}
	r.stage = stageBound
	// The unsigned attachment is evaluated after binding, in its own
	// dimension only (PKG-VDELIV-072/073).
	if r.d.Attachment, r.d.AttachmentState, err = readDeliveryAttachment(ctx, source, nodes, l); err != nil {
		return r, err
	}
	return r, ctx.Err()
}

// readDeliveryAttachment reports attachment.json in its own dimension
// (PKG-VDELIV-073): ABSENT, PRESENT_UNSIGNED when it parses (PKG-CONTRACT-009)
// and passes its v1 schema, otherwise INVALID. A protocol failure of this
// file, including its byte policy, is never a structure or signature failure;
// only cancellation and Host I/O errors are returned.
func readDeliveryAttachment(ctx context.Context, source TreeReader, nodes map[string]TreeEntry, l Limits) (*VersionDeliveryAttachment, AttachmentState, error) {
	path := deliveryDir + "/attachment.json"
	if e, ok := nodes[path]; !ok || e.Kind != "file" {
		return nil, AttachmentAbsent, nil
	}
	b, err := readRootBytes(ctx, source, nodes, path, l.MaxJSONBytes)
	var a VersionDeliveryAttachment
	if err == nil {
		var v any
		if v, err = ReadProtocolJSON(ctx, bytes.NewReader(b), l); err == nil {
			if err = validateOptionalValue(ctx, v, l, 0); err == nil {
				a, err = parseDeliveryAttachment(v)
			}
		}
	}
	if err != nil {
		var p *ProtocolError
		if errors.As(err, &p) && ctx.Err() == nil {
			return nil, AttachmentInvalid, nil
		}
		return nil, AttachmentNotChecked, err
	}
	return &a, AttachmentPresentUnsigned, nil
}

// compareDeliveryPayload hashes every manifest file at its derived payload
// path. Bytes are never taken from anywhere else (PKG-VDELIV-023).
func compareDeliveryPayload(ctx context.Context, source TreeReader, d VersionDelivery, l Limits) (PayloadComparison, error) {
	out := PayloadComparison{State: PayloadNotChecked, Integrity: IntegrityNotChecked, Missing: []string{}, Altered: []string{}, Extra: []string{}}
	paths, err := d.Manifest.Paths(ctx, l)
	if err != nil {
		return out, err
	}
	expected := map[string]Entry{}
	for _, e := range d.Manifest.Entries {
		expected[paths[e.ID()]] = e
	}
	actual := map[string]TreeEntry{}
	for _, e := range d.Entries {
		if e.Path != ".packtell" && !strings.HasPrefix(e.Path, ".packtell/") {
			actual[e.Path] = e
		}
	}
	ordered := make([]string, 0, len(expected))
	for p := range expected {
		ordered = append(ordered, p)
	}
	slices.Sort(ordered)
	for _, p := range ordered {
		e, a := expected[p], actual[p]
		kind := "file"
		if e.Kind == "folder" {
			kind = "directory"
		}
		if a.Kind != kind {
			out.Missing = append(out.Missing, p)
			continue
		}
		if kind != "file" {
			continue
		}
		if a.Size != e.Size {
			out.Altered = append(out.Altered, p)
			continue
		}
		digest, err := hashTransferFile(ctx, source, a)
		if err != nil {
			return out, err
		}
		if ContentID("sha256:"+hex.EncodeToString(digest[:])) != e.ContentID {
			out.Altered = append(out.Altered, p)
		}
	}
	for p := range actual {
		if _, ok := expected[p]; !ok {
			out.Extra = append(out.Extra, p)
		}
	}
	slices.Sort(out.Extra)
	out.Integrity = IntegrityValid
	if len(out.Altered) != 0 {
		out.Integrity = IntegrityInvalid
	} else {
		for _, p := range out.Missing {
			if expected[p].Kind == "file" {
				out.Integrity = IntegrityUnavailable
			}
		}
	}
	out.State = PayloadExact
	if len(out.Missing)+len(out.Altered)+len(out.Extra) != 0 {
		out.State = PayloadMismatch
	}
	return out, ctx.Err()
}

func aggregateSignatures(items []SignatureItem, requireAllValidForTrust bool) SignatureVerification {
	out := SignatureVerification{State: SignatureAbsent, Identity: IdentityUnknown, Items: items, ReasonCodes: []ReasonCode{}}
	if len(items) == 0 {
		out.Items = []SignatureItem{}
		out.ReasonCodes = []ReasonCode{ReasonOK}
		return out
	}
	invalid, trusted, signer := false, false, false
	for _, item := range items {
		invalid = invalid || item.State == SignatureInvalid
		trusted = trusted || item.Identity == IdentityTrusted
		signer = signer || item.Identity == IdentityTrusted || item.Identity == IdentityUntrusted
		for _, code := range item.ReasonCodes {
			if code != ReasonOK && !containsReason(out.ReasonCodes, code) {
				out.ReasonCodes = append(out.ReasonCodes, code)
			}
		}
	}
	out.State = SignatureValid
	if invalid {
		out.State = SignatureInvalid
	}
	if signer {
		out.Identity = IdentityUntrusted
	}
	if trusted && !(requireAllValidForTrust && invalid) {
		out.Identity = IdentityTrusted
	}
	if len(out.ReasonCodes) == 0 {
		out.ReasonCodes = []ReasonCode{ReasonOK}
	}
	return out
}

// verifyDeliveryAttestations verifies included VersionSignatures in the
// `signature` dimension (PKG-CONTRACT-012) and representation signatures in
// their own dimension. Trust purposes never cross between the two kinds.
func verifyDeliveryAttestations(ctx context.Context, source TreeReader, r deliveryRead, l Limits, support CapabilitySupport, trust TrustPolicy) (versions, representations SignatureVerification, err error) {
	d := r.d
	nodes := map[string]TreeEntry{}
	for _, e := range d.Entries {
		nodes[e.Path] = e
	}
	// The unsigned attachment's IDs are deliberately not reserved here: an
	// added or edited attachment.json must not change a signature result.
	used := map[UUID]bool{UUID(d.Package.PackageID): true, UUID(d.Version.VersionID): true, UUID(d.Descriptor.RepresentationID): true}
	for _, e := range d.Manifest.Entries {
		used[e.ID()] = true
	}
	items := []SignatureItem{}
	if len(r.versionSigs) != 0 && !containsText(support.Capabilities, CapabilityVersionSignature) {
		// Optional semantics this Verifier does not implement stay unread.
		versions = SignatureVerification{State: SignatureNotChecked, Identity: IdentityUnknown, Items: []SignatureItem{}, ReasonCodes: []ReasonCode{}}
		for _, path := range r.versionSigs {
			sid := SignatureID(strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".json"))
			versions.Items = append(versions.Items, SignatureItem{Path: path, SignatureID: sid, VersionID: d.Version.VersionID, State: SignatureNotChecked, Identity: IdentityUnknown, ReasonCodes: []ReasonCode{}})
		}
	}
	for _, path := range r.versionSigs {
		if versions.State == SignatureNotChecked {
			break
		}
		sid := SignatureID(strings.TrimSuffix(path[strings.LastIndexByte(path, '/')+1:], ".json"))
		item := SignatureItem{Path: path, SignatureID: sid, VersionID: d.Version.VersionID, State: SignatureNotChecked, Identity: IdentityUnknown, ReasonCodes: []ReasonCode{}}
		var checkErr error
		if used[UUID(sid)] {
			checkErr = schemaError("signature identity reuses another entity")
		} else if !declaredVersionSigning(d.Version.RequiredCapabilities, d.Version.OptionalCapabilities) {
			checkErr = schemaError("signature capability is not declared")
		} else {
			b, err := readRootBytes(ctx, source, nodes, path, l.MaxJSONBytes)
			if err != nil {
				return versions, representations, err
			}
			envelope, parseErr := ReadVersionSignature(ctx, bytes.NewReader(b), l)
			checkErr = parseErr
			if parseErr == nil {
				item.Identity = IdentityUntrusted
				if envelope.SignatureID != sid {
					checkErr = protocolError(ReasonBadSignature, "signature ID disagrees with control path")
				} else {
					item, checkErr = verifySignature(ctx, d.Package.PackageID, d.Version.VersionID, d.SubjectDigest, envelope, l, trust)
					item.Path, item.SignatureID = path, sid
				}
			}
		}
		used[UUID(sid)] = true
		if checkErr != nil {
			if item, checkErr = signatureFailure(item, checkErr); checkErr != nil {
				return versions, representations, checkErr
			}
		}
		items = append(items, item)
	}
	if versions.State != SignatureNotChecked {
		versions = aggregateSignatures(items, false)
	}
	items = []SignatureItem{}
	for _, s := range r.repSigs {
		item := SignatureItem{Path: s.path, SignatureID: s.id, VersionID: d.Version.VersionID, State: SignatureInvalid, Identity: IdentityUntrusted, ReasonCodes: []ReasonCode{ReasonBadSignature}}
		if s.parseErr == nil && !used[UUID(s.id)] {
			if item, err = verifyRepresentationSignature(ctx, d.Descriptor, d.RepresentationDigest, s.id, s.envelope, l, trust); err != nil {
				return versions, representations, err
			}
			item.Path = s.path
		}
		used[UUID(s.id)] = true
		items = append(items, item)
	}
	return versions, aggregateSignatures(items, true), ctx.Err()
}

// verifyDelivery fills the Verify result for a recognized representation.
func verifyDelivery(ctx context.Context, source TreeReader, root RootInspection, l Limits, options VerificationOptions, out *Verification) error {
	result := &out.Result
	result.Representation = RepresentationSingleVersion
	result.HistoryCompleteness = HistoryNotApplicable
	result.WorkingState = WorkingNotChecked
	out.Scope = VerificationScope{Kind: ScopeVersionScoped, Versions: []VersionID{}}
	r, err := readDelivery(ctx, source, root, l, options.Support)
	if r.d.HEAD != "" && r.d.HEAD != UnbornHEAD {
		out.Scope.Versions = []VersionID{VersionID(r.d.HEAD)}
	}
	if r.stage >= stageBinding {
		result.SealedContext = r.d.SealedContextState
	} else if r.stage == stageSealed && err != nil && r.d.SealedContextState == SealedContextInvalid {
		result.SealedContext = SealedContextInvalid
	}
	if err != nil {
		var p *ProtocolError
		if errors.As(err, &p) && p.Code != ReasonResourceLimit {
			result.Structure = StructureInvalid
			if r.namespaceInvalid {
				result.AddReason(ReasonInvalidRepresentation)
			}
			if p.Code == ReasonRepresentationBinding {
				result.Signature = SignatureNotChecked
				if len(r.versionSigs) == 0 {
					result.Signature = SignatureAbsent
				}
			}
		}
		return err
	}
	payload, err := compareDeliveryPayload(ctx, source, r.d, l)
	if err != nil {
		return err
	}
	result.Structure = StructureValid
	result.CommittedIntegrity = payload.Integrity
	result.VersionPayload = payload.State
	// INVALID_ATTACHMENT (and the consequently absent OK) describes only the
	// attachment dimension; ExactDelivery/FormalDelivery ignore it.
	result.Attachment = r.d.AttachmentState
	if result.Attachment == AttachmentInvalid {
		result.AddReason(ReasonInvalidAttachment)
	}
	out.Delivery = &VersionDeliveryVerification{Delivery: r.d, Payload: payload}
	versions, representations, err := verifyDeliveryAttestations(ctx, source, r, l, options.Support, options.Trust)
	if err != nil {
		// Trust or Host failures leave both signature dimensions unchecked.
		return err
	}
	if containsReason(versions.ReasonCodes, ReasonInvalidSchema) {
		result.Structure, result.CommittedIntegrity, result.VersionPayload, result.Attachment = StructureInvalid, IntegrityNotChecked, PayloadNotChecked, AttachmentNotChecked
		result.ReasonCodes = slices.DeleteFunc(result.ReasonCodes, func(c ReasonCode) bool { return c == ReasonInvalidAttachment })
		out.Delivery = nil
		return schemaError("known signature control schema is invalid")
	}
	out.Delivery.VersionSignatures, out.Delivery.RepresentationSignatures = versions, representations
	out.Signatures = versions
	result.Signature, result.Identity = versions.State, versions.Identity
	result.RepresentationSignature, result.RepresentationIdentity = representations.State, representations.Identity
	result.Evidence = EvidenceAbsent
	if payload.State == PayloadMismatch {
		result.AddReason(ReasonVersionPayloadMismatch)
	}
	mergeVerificationReasons(result, versions.ReasonCodes)
	mergeVerificationReasons(result, representations.ReasonCodes)
	if len(result.ReasonCodes) == 0 {
		result.AddReason(ReasonOK)
	}
	return nil
}

// readExactDelivery reads a representation and requires an exact payload and
// no invalid VersionSignature or representation signature. The unsigned
// attachment never affects this gate (PKG-VDELIV-073).
func readExactDelivery(ctx context.Context, source TreeReader, root RootInspection, l Limits, support CapabilitySupport) (deliveryRead, error) {
	r, err := readDelivery(ctx, source, root, l, support)
	if err != nil {
		return r, err
	}
	payload, err := compareDeliveryPayload(ctx, source, r.d, l)
	if err != nil {
		return r, err
	}
	switch {
	case payload.Integrity == IntegrityInvalid:
		return r, protocolError(ReasonObjectHashMismatch, "delivered payload bytes disagree with the manifest")
	case payload.Integrity == IntegrityUnavailable:
		return r, protocolError(ReasonMissingObject, "delivered payload file is absent")
	case payload.State != PayloadExact:
		return r, protocolError(ReasonVersionPayloadMismatch, "delivered payload is not exactly the manifest")
	}
	versions, representations, err := verifyDeliveryAttestations(ctx, source, r, l, support, nil)
	if err != nil {
		return r, err
	}
	if versions.State == SignatureInvalid || representations.State == SignatureInvalid {
		return r, protocolError(ReasonBadSignature, "invalid signature prevents output")
	}
	return r, nil
}

// validateDeliveryTree is the writer gate for Directory/ZIP codecs: only an
// exact representation with no invalid signature is written or accepted on
// read-back. The returned History holds the target Version only; it is never
// a history claim about ancestors.
func validateDeliveryTree(ctx context.Context, source TreeReader, root RootInspection, l Limits, support CapabilitySupport) (History, error) {
	r, err := readExactDelivery(ctx, source, root, l, support)
	if err != nil {
		return History{}, err
	}
	root.Package, root.HEAD = r.d.Package, r.d.HEAD
	v, m := r.d.Version, r.d.Manifest
	root.HeadVersion, root.HeadManifest = &v, &m
	h := History{Root: root, Versions: []CommittedVersion{{v, m}}, Contents: []ContentObjectRef{}}
	seen := map[ContentID]bool{}
	for _, e := range m.Entries {
		if e.Kind == "file" && !seen[e.ContentID] {
			seen[e.ContentID] = true
			h.Contents = append(h.Contents, ContentObjectRef{e.ContentID, e.Size})
		}
	}
	sortContentRefs(h.Contents)
	return h, nil
}

// VersionDeliveryIdentity is the unverified identity of a representation
// artifact: what its representation.json and namespace file names claim.
type VersionDeliveryIdentity struct {
	RepresentationID     RepresentationID
	RepresentationDigest ContentID
	PackageID            PackageID
	VersionID            VersionID
	// VersionSignatureIDs are the descriptor's version_signature_ids.
	VersionSignatureIDs []SignatureID
	// RepresentationSignatureIDs are the sorted signatures/<id>.json names.
	RepresentationSignatureIDs []SignatureID
	Descriptor                 VersionDeliveryDescriptor
}

// InspectVersionDeliveryZIP preflights a ZIP artifact (PKG-CONTRACT-016/017
// on every central/local record and path), requires the single-version
// declarations in format.json and reads representation.json and the
// representation signature file names. It recomputes the representation
// digest from the descriptor but compares no payload, verifies no signature,
// binding or attachment, and reads no payload byte. Use it to tell quickly
// whether an artifact is the representation a Host record names (same
// representation_id and representation_digest, PKG-VDELIV-062); acceptance
// still needs VerifyVersionDelivery. A recognized input without the
// declarations returns ErrNotVersionDelivery.
func InspectVersionDeliveryZIP(ctx context.Context, archive ArchiveSource, l Limits) (VersionDeliveryIdentity, error) {
	source, err := NewZIPSource(archive, l)
	if err != nil {
		return VersionDeliveryIdentity{}, err
	}
	return inspectDeliveryIdentity(ctx, source, l, true)
}

// inspectDeliveryIdentity reads one observation's representation identity.
// declared additionally requires the single-version format declarations.
func inspectDeliveryIdentity(ctx context.Context, source SnapshotSource, l Limits, declared bool) (out VersionDeliveryIdentity, err error) {
	if err = l.Validate(); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if source == nil {
		return out, schemaError("missing Version Delivery source")
	}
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
			out = VersionDeliveryIdentity{}
		}
	}()
	var entries []TreeEntry
	if declared {
		root, err := readRoot(ctx, snapshot, l, VersionDeliverySupport())
		if err != nil {
			return out, err
		}
		if !root.delivery {
			return out, ErrNotVersionDelivery
		}
		entries = root.Entries
	} else {
		raw, err := snapshot.List(ctx, l.MaxEntries)
		if err != nil {
			return out, err
		}
		if entries, err = PreflightTree(ctx, raw, l); err != nil {
			return out, err
		}
	}
	nodes := map[string]TreeEntry{}
	for _, e := range entries {
		nodes[e.Path] = e
	}
	path := deliveryDir + "/representation.json"
	if e, ok := nodes[path]; !ok || e.Kind != "file" {
		return out, invalidRepresentation("representation.json is absent")
	}
	b, err := readRootBytes(ctx, snapshot, nodes, path, l.MaxJSONBytes)
	if err != nil {
		return out, err
	}
	value, err := ReadProtocolJSON(ctx, bytes.NewReader(b), l)
	if err == nil {
		err = validateOptionalValue(ctx, value, l, 0)
	}
	if err == nil {
		out.Descriptor, err = parseDeliveryDescriptor(value)
	}
	if err != nil {
		return out, err
	}
	if out.RepresentationDigest, err = RepresentationDigest(ctx, out.Descriptor, l); err != nil {
		return out, err
	}
	d := out.Descriptor
	out.RepresentationID, out.PackageID, out.VersionID = d.RepresentationID, d.PackageID, d.VersionID
	out.VersionSignatureIDs = slices.Clone(d.VersionSignatureIDs)
	out.RepresentationSignatureIDs = []SignatureID{}
	for _, e := range entries {
		name, ok := strings.CutPrefix(e.Path, deliveryDir+"/signatures/")
		if !ok {
			continue
		}
		id, isJSON := strings.CutSuffix(name, ".json")
		if e.Kind != "file" || !isJSON || !validUUID(id) {
			if declared {
				return out, invalidRepresentation("path outside the exact single-version tree")
			}
			continue
		}
		out.RepresentationSignatureIDs = append(out.RepresentationSignatureIDs, SignatureID(id))
	}
	slices.Sort(out.RepresentationSignatureIDs)
	return out, snapshot.CheckStable(ctx)
}
