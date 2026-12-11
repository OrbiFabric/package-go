// SPDX-License-Identifier: Apache-2.0
package packagego

// Separate types prevent mixing facts from unrelated verification dimensions.
type Recognition string
type StructureState string
type WorkingState string
type IntegrityState string
type CompletenessState string
type SignatureState string
type IdentityState string
type EvidenceState string
type OnlineState string
type ReasonCode string

// Version Delivery dimensions (package-spec chapter 12, PKG-VDELIV-070..073).
type RepresentationState string
type PayloadState string

// AttachmentState reports the unsigned attachment.json of a single-version
// representation (PKG-VDELIV-073). It never changes another dimension.
type AttachmentState string

const (
	Recognized                         Recognition       = "RECOGNIZED"
	NotPackage                         Recognition       = "NOT_PACKAGE"
	Unsupported                        Recognition       = "UNSUPPORTED"
	StructureValid                     StructureState    = "VALID"
	StructureInvalid                   StructureState    = "INVALID"
	StructureNotChecked                StructureState    = "NOT_CHECKED"
	WorkingUnborn                      WorkingState      = "UNBORN"
	WorkingClean                       WorkingState      = "CLEAN"
	WorkingDirty                       WorkingState      = "DIRTY"
	WorkingUnreadable                  WorkingState      = "UNREADABLE"
	WorkingNotChecked                  WorkingState      = "NOT_CHECKED"
	IntegrityValid                     IntegrityState    = "VALID"
	IntegrityInvalid                   IntegrityState    = "INVALID"
	IntegrityUnavailable               IntegrityState    = "UNAVAILABLE"
	IntegrityNotChecked                IntegrityState    = "NOT_CHECKED"
	HistoryFull                        CompletenessState = "FULL"
	HistoryNotFull                     CompletenessState = "NOT_FULL"
	HistoryInvalid                     CompletenessState = "INVALID"
	HistoryNotChecked                  CompletenessState = "NOT_CHECKED"
	HistoryNotApplicable               CompletenessState = "NOT_APPLICABLE"
	SignatureValid                     SignatureState    = "VALID"
	SignatureInvalid                   SignatureState    = "INVALID"
	SignatureAbsent                    SignatureState    = "ABSENT"
	SignatureNotChecked                SignatureState    = "NOT_CHECKED"
	IdentityUntrusted                  IdentityState     = "UNTRUSTED"
	IdentityTrusted                    IdentityState     = "TRUSTED"
	IdentityUnknown                    IdentityState     = "UNKNOWN"
	EvidenceValid                      EvidenceState     = "VALID"
	EvidenceInvalid                    EvidenceState     = "INVALID"
	EvidenceAbsent                     EvidenceState     = "ABSENT"
	EvidenceNotChecked                 EvidenceState     = "NOT_CHECKED"
	OnlineNotRequested                 OnlineState       = "NOT_REQUESTED"
	OnlineCurrent                      OnlineState       = "CURRENT"
	OnlineRevoked                      OnlineState       = "REVOKED"
	OnlineUnavailable                  OnlineState       = "UNAVAILABLE"
	ReasonOK                           ReasonCode        = "OK"
	ReasonNotPackage                   ReasonCode        = "NOT_PACKAGE"
	ReasonUnsupportedProtocol          ReasonCode        = "UNSUPPORTED_PROTOCOL"
	ReasonUnknownRequiredCapability    ReasonCode        = "UNKNOWN_REQUIRED_CAPABILITY"
	ReasonInvalidSchema                ReasonCode        = "INVALID_SCHEMA"
	ReasonInvalidHEAD                  ReasonCode        = "INVALID_HEAD"
	ReasonNonLinearHistory             ReasonCode        = "NON_LINEAR_HISTORY"
	ReasonMissingParent                ReasonCode        = "MISSING_PARENT"
	ReasonMissingObject                ReasonCode        = "MISSING_OBJECT"
	ReasonObjectHashMismatch           ReasonCode        = "OBJECT_HASH_MISMATCH"
	ReasonBadSignature                 ReasonCode        = "BAD_SIGNATURE"
	ReasonPathTraversal                ReasonCode        = "PATH_TRAVERSAL"
	ReasonCaseConflict                 ReasonCode        = "CASE_CONFLICT"
	ReasonUnicodeNormalizationConflict ReasonCode        = "UNICODE_NORMALIZATION_CONFLICT"
	ReasonInvalidPath                  ReasonCode        = "INVALID_PATH"
	ReasonResourceLimit                ReasonCode        = "RESOURCE_LIMIT"
	ReasonUnsafeArchive                ReasonCode        = "UNSAFE_ARCHIVE"
	ReasonStaleHEAD                    ReasonCode        = "STALE_HEAD"
	ReasonInvalidMetadata              ReasonCode        = "INVALID_METADATA"
	ReasonInvalidEvidence              ReasonCode        = "INVALID_EVIDENCE"
	ReasonVersionPayloadMismatch       ReasonCode        = "VERSION_PAYLOAD_MISMATCH"
	ReasonRepresentationBinding        ReasonCode        = "REPRESENTATION_BINDING_MISMATCH"
	ReasonInvalidRepresentation        ReasonCode        = "INVALID_REPRESENTATION"
	// ReasonInvalidAttachment describes only the attachment dimension; it
	// never rejects or downgrades the artifact (PKG-VDELIV-073).
	ReasonInvalidAttachment ReasonCode = "INVALID_ATTACHMENT"
	// Single-version delivery receipt results (PKG-VDELIV-066).
	ReasonReceiptRepresentationMismatch ReasonCode = "RECEIPT_REPRESENTATION_MISMATCH"
	ReasonReceiptArtifactMismatch       ReasonCode = "RECEIPT_ARTIFACT_MISMATCH"

	RepresentationCompletePackage RepresentationState = "COMPLETE_PACKAGE"
	RepresentationSingleVersion   RepresentationState = "SINGLE_VERSION"
	RepresentationNotChecked      RepresentationState = "NOT_CHECKED"
	PayloadExact                  PayloadState        = "EXACT"
	PayloadMismatch               PayloadState        = "MISMATCH"
	PayloadNotChecked             PayloadState        = "NOT_CHECKED"
	// AttachmentPresentUnsigned: attachment.json parses and passes its v1
	// schema. It says nothing about the truth or origin of its content.
	AttachmentPresentUnsigned AttachmentState = "PRESENT_UNSIGNED"
	AttachmentAbsent          AttachmentState = "ABSENT"
	AttachmentInvalid         AttachmentState = "INVALID"
	AttachmentNotChecked      AttachmentState = "NOT_CHECKED"
)

type Result struct {
	Recognition         Recognition       `json:"recognition"`
	Structure           StructureState    `json:"structure"`
	WorkingState        WorkingState      `json:"working_state"`
	CommittedIntegrity  IntegrityState    `json:"committed_integrity"`
	HistoryCompleteness CompletenessState `json:"history_completeness"`
	Signature           SignatureState    `json:"signature"`
	Identity            IdentityState     `json:"identity"`
	Evidence            EvidenceState     `json:"evidence"`
	Online              OnlineState       `json:"online"`
	// The Version Delivery dimensions are reported only by a Verifier whose
	// CapabilitySupport includes CapabilityVersionDelivery; otherwise they
	// stay NOT_CHECKED/UNKNOWN and every other dimension is unchanged.
	Representation          RepresentationState `json:"representation"`
	VersionPayload          PayloadState        `json:"version_payload"`
	RepresentationSignature SignatureState      `json:"representation_signature"`
	// RepresentationIdentity concerns representation signers only; Identity
	// stays VersionSignature-only.
	RepresentationIdentity IdentityState      `json:"representation_identity"`
	SealedContext          SealedContextState `json:"sealed_context"`
	// Attachment is the unsigned attachment.json of a single-version
	// representation; NOT_CHECKED for any other input or when structure is
	// INVALID. INVALID here never rejects or downgrades the artifact.
	Attachment  AttachmentState `json:"attachment"`
	ReasonCodes []ReasonCode    `json:"reason_codes"`
}

// UncheckedResult never advertises successful checks. Recognition has no
// NOT_CHECKED vocabulary value and stays unset until a discriminator is read.
func UncheckedResult() Result {
	return Result{Structure: StructureNotChecked, WorkingState: WorkingNotChecked,
		CommittedIntegrity: IntegrityNotChecked, HistoryCompleteness: HistoryNotChecked,
		Signature: SignatureNotChecked, Identity: IdentityUnknown,
		Evidence: EvidenceNotChecked, Online: OnlineNotRequested,
		Representation: RepresentationNotChecked, VersionPayload: PayloadNotChecked,
		RepresentationSignature: SignatureNotChecked, RepresentationIdentity: IdentityUnknown,
		SealedContext: SealedContextNotChecked, Attachment: AttachmentNotChecked, ReasonCodes: []ReasonCode{}}
}

func (r *Result) AddReason(code ReasonCode) {
	for _, old := range r.ReasonCodes {
		if old == code {
			return
		}
	}
	r.ReasonCodes = append(r.ReasonCodes, code)
}

// ProtocolError denotes a protocol reason, not cancellation or Host I/O failure.
// Detail must describe protocol facts without credentials or private locators.
type ProtocolError struct {
	Code   ReasonCode
	Detail string
}

func (e *ProtocolError) Error() string                   { return string(e.Code) + ": " + e.Detail }
func protocolError(code ReasonCode, detail string) error { return &ProtocolError{code, detail} }
