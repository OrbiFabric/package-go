// SPDX-License-Identifier: Apache-2.0
// Package conformance exposes read-only frozen shared inputs for SDK runners.
// Loading or checking assets is not implementation conformance certification.
package conformance

import (
	"io/fs"

	"github.com/orbifabric/package-go/internal/specassets"
	"github.com/orbifabric/package-go/internal/specassets/vdelivery"
)

// SpecCommit pins the base frozen suite (levels Core Reader .. ZIP Codec).
const SpecCommit = specassets.Commit

// VersionDeliverySpecCommit pins the separate Version Delivery snapshot: the
// d6210ea manifest, vd-* fixtures, chapter 12 schemas, profile, vector and
// vocabulary. It does not replace or re-pin the base suite.
const VersionDeliverySpecCommit = vdelivery.Commit

func Assets() fs.FS       { return specassets.FS() }
func VerifyAssets() error { return specassets.Verify() }

func VersionDeliveryAssets() fs.FS       { return vdelivery.FS() }
func VerifyVersionDeliveryAssets() error { return vdelivery.Verify() }
