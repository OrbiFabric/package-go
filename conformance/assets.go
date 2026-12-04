// SPDX-License-Identifier: Apache-2.0
// Package conformance exposes read-only frozen shared inputs for SDK runners.
// Loading or checking assets is not implementation conformance certification.
package conformance

import (
	"errors"
	"io"
	"io/fs"
	"slices"

	"github.com/orbifabric/package-go/internal/specassets"
	"github.com/orbifabric/package-go/internal/specassets/vdelivery"
)

// SpecCommit pins the base suite (levels Core Reader .. ZIP Codec): every
// non-chapter-12 machine asset of the pinned package-spec commit.
const SpecCommit = specassets.Commit

// VersionDeliverySpecCommit pins the Version Delivery snapshot: the manifest,
// every vd-* fixture (Version Delivery Verifier and Version Delivery Receipt
// Verifier levels), the chapter 12 schemas, profile, vector and vocabulary.
// It is the same commit as SpecCommit; the two snapshots together are exactly
// that commit's machine-asset tree.
const VersionDeliverySpecCommit = vdelivery.Commit

// Assets is the whole machine-asset tree of SpecCommit: the base snapshot
// with the Version Delivery snapshot overlaid (files present in both are
// byte-identical). Every fixture its conformance/manifest.v2.json lists,
// including the vd-* rows, can be read from it. A runner for the seven base
// levels selects its rows by level; the manifest also lists the two chapter
// 12 levels and five vd-* fixtures tagged Complete Reader/Verifier whose
// expected results include the chapter 12 dimensions.
func Assets() fs.FS { return overlay{specassets.FS(), vdelivery.FS()} }

// VerifyAssets checks both embedded snapshots against their pinned digests.
func VerifyAssets() error { return errors.Join(specassets.Verify(), vdelivery.Verify()) }

// VersionDeliveryAssets is the Version Delivery snapshot alone.
func VersionDeliveryAssets() fs.FS       { return vdelivery.FS() }
func VerifyVersionDeliveryAssets() error { return vdelivery.Verify() }

// overlay serves a file from the first layer that has it and merges
// directories of every layer.
type overlay []fs.FS

func (o overlay) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	var dir fs.File
	for _, layer := range o {
		info, err := fs.Stat(layer, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if dir != nil {
				_ = dir.Close()
				return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
			}
			return layer.Open(name)
		}
		if dir == nil {
			if dir, err = layer.Open(name); err != nil {
				return nil, err
			}
		}
	}
	if dir == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &overlayDir{File: dir, fsys: o, name: name}, nil
}

func (o overlay) ReadDir(name string) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	found := false
	for _, layer := range o {
		entries, err := fs.ReadDir(layer, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = true
		for _, e := range entries {
			if !slices.ContainsFunc(out, func(d fs.DirEntry) bool { return d.Name() == e.Name() }) {
				out = append(out, e)
			}
		}
	}
	if !found {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int {
		switch {
		case a.Name() < b.Name():
			return -1
		case a.Name() > b.Name():
			return 1
		}
		return 0
	})
	return out, nil
}

// overlayDir is a merged directory; ReadDir(n) pages the merged listing.
type overlayDir struct {
	fs.File
	fsys    overlay
	name    string
	entries []fs.DirEntry
	read    bool
}

func (d *overlayDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if !d.read {
		entries, err := d.fsys.ReadDir(d.name)
		if err != nil {
			return nil, err
		}
		d.entries, d.read = entries, true
	}
	if n <= 0 {
		out := d.entries
		d.entries = nil
		return out, nil
	}
	if len(d.entries) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(d.entries))
	out := d.entries[:n]
	d.entries = d.entries[n:]
	return out, nil
}
