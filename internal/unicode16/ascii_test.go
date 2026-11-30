// SPDX-License-Identifier: Apache-2.0
package unicode16

import (
	"math/rand"
	"testing"
)

// The ASCII fast paths return exactly what the table-driven algorithms return.
func TestASCIIFastPathsAgreeWithTheTables(t *testing.T) {
	check := func(s string) {
		t.Helper()
		if !ascii(s) {
			t.Fatalf("%q is not ASCII", s)
		}
		if got, want := NFC(s), nfc(s); got != want {
			t.Fatalf("NFC(%q)=%q want %q", s, got, want)
		}
		if got, want := Fold(s), fullFold(s); got != want {
			t.Fatalf("Fold(%q)=%q want %q", s, got, want)
		}
		if got, want := CollisionKey(s), nfc(fullFold(nfc(s))); got != want {
			t.Fatalf("CollisionKey(%q)=%q want %q", s, got, want)
		}
	}
	check("")
	for a := 0; a < 0x80; a++ {
		check(string(rune(a)))
		for b := 0; b < 0x80; b++ {
			check(string([]byte{byte(a), byte(b)}))
		}
	}
	random := rand.New(rand.NewSource(1))
	for n := 0; n < 20000; n++ {
		b := make([]byte, random.Intn(80))
		for i := range b {
			b[i] = byte(random.Intn(0x80))
		}
		check(string(b))
	}
	check(".packtell/objects/sha256/ab/abcdef0123456789")
	check("Report FINAL.PDF")
}

// One non-ASCII byte anywhere takes the table-driven path.
func TestNonASCIIStillNormalizes(t *testing.T) {
	if ascii("Café") || NFC("Café") != "Café" {
		t.Fatal("combining mark after ASCII was not composed")
	}
	if CollisionKey("STRASSE") != "strasse" || CollisionKey("STRAßE") != "strasse" {
		t.Fatal("full folding changed")
	}
	if CollisionKey("Å") != CollisionKey("å") {
		t.Fatal("decomposed and composed forms do not collide")
	}
}
