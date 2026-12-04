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

// archiveDigest hashes the raw bytes of one archive observation.
func archiveDigest(ctx context.Context, source ArchiveSource, l Limits) (digest ContentID, size int64, err error) {
	if source == nil {
		return "", 0, schemaError("missing artifact archive")
	}
	archive, err := source.BeginArchive(ctx)
	if err != nil {
		if archive != nil {
			err = errors.Join(err, archive.Close())
		}
		return "", 0, err
	}
	if archive == nil {
		return "", 0, schemaError("missing artifact archive observation")
	}
	defer func() { err = errors.Join(err, archive.Close()) }()
	size = archive.Size()
	if size < 0 {
		return "", 0, schemaError("invalid artifact size")
	}
	if size > l.MaxTotalBytes {
		return "", 0, protocolError(ReasonResourceLimit, "artifact exceeds the total byte policy")
	}
	digest, n, err := ArtifactDigestOf(ctx, io.NewSectionReader(zipContextReaderAt{ctx, archive}, 0, size), l)
	if err != nil {
		return "", 0, err
	}
	if n != size {
		return "", 0, ErrUnstableWorkingTree
	}
	return digest, size, archive.CheckStable(ctx)
}
