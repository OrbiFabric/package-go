// SPDX-License-Identifier: Apache-2.0
// Package conformance exposes read-only frozen shared inputs for SDK runners.
// Loading or checking assets is not implementation conformance certification.
package conformance

import (
	"io/fs"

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

func Assets() fs.FS       { return specassets.FS() }
func VerifyAssets() error { return specassets.Verify() }

func VersionDeliveryAssets() fs.FS       { return vdelivery.FS() }
func VerifyVersionDeliveryAssets() error { return vdelivery.Verify() }
