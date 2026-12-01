// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"io"
)

// Test-only access to the unexported memory encoder and to the legacy Commit
// path with deterministic identity entropy.
var EncodeMemoryForTest = encodeMemory

func CommitLegacyWithEntropyForTest(ctx context.Context, host CommitHost, request CommitRequest, entropy io.Reader, l Limits, support CapabilitySupport) (CommittedVersion, error) {
	out, err := commitVersion(ctx, host, request, CommitOptions{Entropy: entropy}, l, support, true)
	return out.Committed, err
}
