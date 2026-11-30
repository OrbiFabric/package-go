// SPDX-License-Identifier: Apache-2.0
package packagego_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	pkg "github.com/orbifabric/package-go"
)

// A control document of the listed size is read in one block plus EOF, so a
// Host that reauthorizes each Read does so twice per document, not once per
// growth step of a buffer.
func TestControlDocumentsAreReadInOneBlock(t *testing.T) {
	ctx, l := context.Background(), pkg.DefaultLimits()
	source := treeFixture(t, "core-minimal")
	readers := map[string]*countingWorkingReader{}
	source.openOverride = func(path string, b []byte) io.ReadCloser {
		r := &countingWorkingReader{Reader: bytes.NewReader(b)}
		readers[path] = r
		return io.NopCloser(r)
	}
	history, err := pkg.ReadHistory(ctx, source, l, supportAllVocabulary())
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Versions) == 0 {
		t.Fatal("fixture has no Version")
	}
	documents := 0
	for path, r := range readers {
		if !strings.HasPrefix(path, ".packtell/") || strings.HasPrefix(path, ".packtell/objects/") {
			continue
		}
		documents++
		if r.calls > 2 {
			t.Errorf("%s took %d Host reads", path, r.calls)
		}
	}
	if documents == 0 {
		t.Fatal("no control document was read")
	}
}

// Reading by the listed size changes nothing about what is accepted: a stream
// longer or shorter than its listing is an unstable observation, and a Host
// read failure is returned as it was before.
func TestControlDocumentThatDiffersFromItsListingIsRejected(t *testing.T) {
	ctx, l := context.Background(), pkg.DefaultLimits()
	for name, change := range map[string]func([]byte) []byte{
		"longer":  func(b []byte) []byte { return append(bytes.Clone(b), ' ') },
		"shorter": func(b []byte) []byte { return b[:len(b)-1] },
		"empty":   func([]byte) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			source := treeFixture(t, "core-minimal")
			source.openOverride = func(path string, b []byte) io.ReadCloser {
				if strings.HasSuffix(path, "/manifest.json") {
					return io.NopCloser(bytes.NewReader(change(b)))
				}
				return io.NopCloser(bytes.NewReader(b))
			}
			if _, err := pkg.ReadHistory(ctx, source, l, supportAllVocabulary()); !errors.Is(err, pkg.ErrUnstableWorkingTree) {
				t.Fatalf("manifest %s than listed: %v", name, err)
			}
		})
	}
	source := treeFixture(t, "core-minimal")
	source.openOverride = func(path string, b []byte) io.ReadCloser {
		if strings.HasSuffix(path, "/manifest.json") {
			return io.NopCloser(&countingWorkingReader{Reader: bytes.NewReader(b), failAt: 2})
		}
		return io.NopCloser(bytes.NewReader(b))
	}
	if _, err := pkg.ReadHistory(ctx, source, l, supportAllVocabulary()); !errors.Is(err, errRevokedDuringScan) {
		t.Fatalf("a Host read failure after the bytes was not returned: %v", err)
	}
}
