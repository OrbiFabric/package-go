// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
)

// ArtifactDigestOf streams r and returns H(raw bytes) in the format of
// ZIPWriteResult.ArtifactDigest ("sha256:" + lowercase hex) with the byte
// count. It is the transport digest of an artifact (PKG-CODEC-003, the
// receipt artifact_digest), never a Version subject or representation digest.
// More than l.MaxTotalBytes, the bound WriteZIP applies to the artifact it
// writes, is RESOURCE_LIMIT. ctx is checked between reads. It does not close r.
func ArtifactDigestOf(ctx context.Context, r io.Reader, l Limits) (ContentID, int64, error) {
	if err := l.Validate(); err != nil {
		return "", 0, err
	}
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if r == nil {
		return "", 0, schemaError("missing artifact stream")
	}
	h := sha256.New()
	limit := l.MaxTotalBytes
	if limit < math.MaxInt64 {
		limit++
	}
	n, err := io.Copy(h, io.LimitReader(contextReader{ctx, r}, limit))
	if err != nil {
		return "", 0, err
	}
	if n > l.MaxTotalBytes {
		return "", 0, protocolError(ReasonResourceLimit, "artifact exceeds the total byte policy")
	}
	if err = ctx.Err(); err != nil {
		return "", 0, err
	}
	return ContentID("sha256:" + hex.EncodeToString(h.Sum(nil))), n, nil
}

// snapshotDigest hashes the raw bytes of one begun archive observation. The
// caller owns the observation, including its final CheckStable and Close.
func snapshotDigest(ctx context.Context, archive ArchiveSnapshot, l Limits) (ContentID, error) {
	size := archive.Size()
	if size < 0 {
		return "", errors.New("packagego: archive observation reports a negative size")
	}
	if size > l.MaxTotalBytes {
		return "", protocolError(ReasonResourceLimit, "artifact exceeds the total byte policy")
	}
	digest, n, err := ArtifactDigestOf(ctx, io.NewSectionReader(zipContextReaderAt{ctx, archive}, 0, size), l)
	if err != nil {
		return "", err
	}
	if n != size {
		return "", ErrUnstableWorkingTree
	}
	return digest, nil
}

// heldArchive lends one begun archive observation to NewZIPSource, so that a
// raw-byte digest and the tree read from it describe the same bytes. Closing
// the lent observation leaves it open for its owner.
type heldArchive struct{ archive ArchiveSnapshot }

func (h heldArchive) BeginArchive(ctx context.Context) (ArchiveSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return lentArchive{h.archive}, nil
}

type lentArchive struct{ ArchiveSnapshot }

func (lentArchive) Close() error { return nil }
