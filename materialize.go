// SPDX-License-Identifier: Apache-2.0
package packagego

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sort"
)

type MaterializationEntry struct {
	Path      string
	Kind      string
	ID        UUID
	ContentID ContentID
	Size      int64
	// SourcePath is where the verified bytes are read: the committed object
	// path of a full-history Package, or the root payload path of a
	// single-version representation. Empty for directories.
	SourcePath string
}

// MaterializationPlan is the logical tree of one committed Version. PackageID
// and VersionID are the source's identities; a Host saving the tree as its
// own new Package allocates new identities and fabricates no ancestors.
type MaterializationPlan struct {
	PackageID PackageID
	VersionID VersionID
	Entries   []MaterializationEntry
	// Source is SINGLE_VERSION for a verified single-version representation
	// (no full-history claim, PKG-VDELIV-002) and COMPLETE_PACKAGE otherwise.
	Source RepresentationState
}

// PayloadWriter receives only preflighted relative paths in caller-isolated
// pending output. It must not overwrite existing published data, follow links,
// use hardlinks as historical backing, or publish the output on its own.
// On any SDK error the caller discards this pending output. All operations,
// streams and closes must honor cancellation and durable Host error semantics.
type PayloadWriter interface {
	Mkdir(ctx context.Context, relativePath string) error
	Create(ctx context.Context, relativePath string) (io.WriteCloser, error)
}

// PlanMaterializeVersion plans one committed Version's tree. With support
// naming CapabilityVersionDelivery it also accepts a single-version
// representation (the "save as my Package" source): the representation must
// verify as an exact delivery with no invalid signature, id must be its
// target, and no full history is required or claimed.
func PlanMaterializeVersion(ctx context.Context, source TreeReader, id VersionID, l Limits, support CapabilitySupport) (MaterializationPlan, error) {
	root, err := readRoot(ctx, source, l, support)
	if err == nil && root.delivery {
		h, err := validateDeliveryTree(ctx, source, root, l, support)
		if err != nil {
			return MaterializationPlan{}, err
		}
		plan, err := planMaterialize(ctx, h, id, l)
		if err != nil {
			return MaterializationPlan{}, err
		}
		plan.Source = RepresentationSingleVersion
		for i, e := range plan.Entries {
			if e.Kind == "file" {
				plan.Entries[i].SourcePath = e.Path
			}
		}
		return plan, nil
	}
	if err != nil {
		return MaterializationPlan{}, err
	}
	h, err := readHistory(ctx, source, root, l, support)
	if err != nil {
		return MaterializationPlan{}, err
	}
	return planMaterialize(ctx, h, id, l)
}
func planMaterialize(ctx context.Context, h History, id VersionID, l Limits) (MaterializationPlan, error) {
	if err := UUID(id).Validate(); err != nil {
		return MaterializationPlan{}, err
	}
	for _, record := range h.Versions {
		if record.Version.VersionID == id {
			paths, err := record.Manifest.Paths(ctx, l)
			if err != nil {
				return MaterializationPlan{}, err
			}
			plan := MaterializationPlan{PackageID: h.Root.Package.PackageID, VersionID: id, Entries: []MaterializationEntry{}, Source: RepresentationCompletePackage}
			raw := []TreeEntry{}
			for _, e := range record.Manifest.Entries {
				kind := "file"
				if e.Kind == "folder" {
					kind = "directory"
				}
				path := paths[e.ID()]
				sourcePath := ""
				if kind == "file" {
					if sourcePath, err = (ContentObjectRef{e.ContentID, e.Size}).ObjectPath(); err != nil {
						return MaterializationPlan{}, err
					}
				}
				plan.Entries = append(plan.Entries, MaterializationEntry{path, kind, e.ID(), e.ContentID, e.Size, sourcePath})
				raw = append(raw, TreeEntry{Path: path, Kind: kind, Size: e.Size})
			}
			if _, err = PreflightTree(ctx, raw, l); err != nil {
				return MaterializationPlan{}, err
			}
			sort.Slice(plan.Entries, func(i, j int) bool { return plan.Entries[i].Path < plan.Entries[j].Path })
			return plan, nil
		}
	}
	return MaterializationPlan{}, protocolError(ReasonMissingParent, "requested historical Version is absent")
}

// MaterializeVersionPayload reconstructs one committed logical tree offline,
// including explicit empty folders, using only committed object paths (or the
// verified root payload of a single-version representation). It does
// not publish a Package container, move HEAD, fetch content, sign or modify DBs.
func MaterializeVersionPayload(ctx context.Context, source TreeReader, id VersionID, pending PayloadWriter, l Limits, support CapabilitySupport) error {
	if pending == nil {
		return schemaError("missing pending payload writer")
	}
	plan, err := PlanMaterializeVersion(ctx, source, id, l, support)
	if err != nil {
		return err
	}
	for _, entry := range plan.Entries {
		if err = ctx.Err(); err != nil {
			return err
		}
		if entry.Kind == "directory" {
			if err = pending.Mkdir(ctx, entry.Path); err != nil {
				return err
			}
			continue
		}
		r, err := source.Open(ctx, entry.SourcePath)
		if err != nil {
			if r != nil {
				_ = r.Close()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, fs.ErrNotExist) {
				return protocolError(ReasonMissingObject, "historical object is unavailable")
			}
			return err
		}
		if r == nil {
			return protocolError(ReasonMissingObject, "historical object is unavailable")
		}
		w, err := pending.Create(ctx, entry.Path)
		if err != nil {
			_ = r.Close()
			return err
		}
		if w == nil {
			_ = r.Close()
			return schemaError("missing pending output stream")
		}
		copyErr := CopyVerifiedContent(ctx, w, r, entry.ContentID, entry.Size, l)
		readCloseErr := r.Close()
		writeCloseErr := w.Close()
		if copyErr != nil {
			return copyErr
		}
		if readCloseErr != nil {
			return readCloseErr
		}
		if writeCloseErr != nil {
			return writeCloseErr
		}
	}
	return ctx.Err()
}
