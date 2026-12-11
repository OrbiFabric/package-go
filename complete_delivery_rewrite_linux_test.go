// SPDX-License-Identifier: Apache-2.0
//go:build linux

package packagego_test

import (
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"testing"

	pkg "github.com/orbifabric/package-go"
)

// A Directory is an equally good source, and the plan publishes as one.
func TestRewriteCompleteDeliveryFromDirectory(t *testing.T) {
	root, _ := directoryFixture(t, "multi-delivery")
	_, original := readDirectoryBytes(t, root)
	title := "Directory delivery"
	plan, err := cdRewrite(nativeDirectorySource(t, root), pkg.CompleteDeliveryRewrite{Replace: cdDelivery31, Title: &title})
	if err != nil {
		t.Fatal(err)
	}
	base := cdVerify(t, nativeDirectorySource(t, root))
	next, _ := cdWriteZIP(t, plan.Source())
	if got := cdVerify(t, zipSource(t, next, conformancePolicy())); !reflect.DeepEqual(got.Result, base.Result) || !cdDeliveries(got)[plan.Delivery().DeliveryID].Valid {
		t.Fatalf("%+v", got.Result)
	}
	destination := filepath.Join(t.TempDir(), "published")
	if _, err = pkg.PublishDirectory(context.Background(), plan.Source(), nativeDirectoryHost(t, destination), pkg.DefaultLimits(), pkg.CompleteSupport()); err != nil {
		t.Fatal(err)
	}
	if got := cdVerify(t, nativeDirectorySource(t, destination)); !reflect.DeepEqual(got.Result, base.Result) {
		t.Fatalf("%+v", got.Result)
	}
	_, published := readDirectoryBytes(t, destination)
	for p, b := range original {
		if p == cdDeliveryPath(cdDelivery31) {
			if _, ok := published[p]; ok {
				t.Fatal("old delivery.json kept")
			}
		} else if !bytes.Equal(published[p], b) {
			t.Fatal("rewrite changed", p)
		}
	}
	if _, after := readDirectoryBytes(t, root); !reflect.DeepEqual(after, original) {
		t.Fatal("the source Directory changed")
	}
}
