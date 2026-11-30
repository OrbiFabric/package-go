// SPDX-License-Identifier: Apache-2.0
// Package unicode16 implements exact Unicode 16.0.0 canonical normalization.
// It never inserts stream-safe CGJ characters or uses current Go Unicode tables.
// Tables derive from public UCD inputs; see source-lock.json and UNICODE-LICENSE.
package unicode16

import (
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
)

//go:embed tables.json
var rawTables []byte
var ccc map[rune]int
var decomp map[rune][]rune
var compose map[[2]rune]rune
var fold map[rune][]rune

func init() {
	var t struct {
		Version string
		CCC     map[string]int
		Decomp  map[string][]rune
		Compose map[string]rune
		Fold    map[string][]rune
	}
	if err := json.Unmarshal(rawTables, &t); err != nil || t.Version != "16.0.0" {
		panic("invalid pinned Unicode 16 tables")
	}
	fold = map[rune][]rune{}
	for k, v := range t.Fold {
		n, _ := strconv.Atoi(k)
		fold[rune(n)] = v
	}
	ccc = map[rune]int{}
	decomp = map[rune][]rune{}
	compose = map[[2]rune]rune{}
	for k, v := range t.CCC {
		n, _ := strconv.Atoi(k)
		ccc[rune(n)] = v
	}
	for k, v := range t.Decomp {
		n, _ := strconv.Atoi(k)
		decomp[rune(n)] = v
	}
	for k, v := range t.Compose {
		p := strings.Split(k, ",")
		a, _ := strconv.Atoi(p[0])
		b, _ := strconv.Atoi(p[1])
		compose[[2]rune{rune(a), rune(b)}] = v
	}
	// The ASCII fast paths below rely on these properties of the pinned tables:
	// no ASCII scalar decomposes or has a nonzero combining class, no two ASCII
	// scalars compose, and folding changes exactly A-Z to a-z.
	for r := rune(0); r < 0x80; r++ {
		if _, ok := decomp[r]; ok || ccc[r] != 0 {
			panic("pinned Unicode 16 tables decompose an ASCII scalar")
		}
		folded, ok := fold[r]
		if ok != (r >= 'A' && r <= 'Z') || ok && (len(folded) != 1 || folded[0] != r+'a'-'A') {
			panic("pinned Unicode 16 tables fold ASCII other than A-Z")
		}
	}
	for pair := range compose {
		if pair[0] < 0x80 && pair[1] < 0x80 {
			panic("pinned Unicode 16 tables compose two ASCII scalars")
		}
	}
}

// ascii reports whether s holds only ASCII bytes. For such a string NFC is the
// identity and full case folding lowers A-Z; init proves both against the
// pinned tables. Protocol control paths are ASCII and are normalized many
// times per operation.
func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
func asciiFold(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

const (
	sBase  = 0xac00
	lBase  = 0x1100
	vBase  = 0x1161
	tBase  = 0x11a7
	lCount = 19
	vCount = 21
	tCount = 28
	nCount = vCount * tCount
	sCount = lCount * nCount
)

func appendDecomposed(out []rune, c rune) []rune {
	if c >= sBase && c < sBase+sCount {
		n := c - sBase
		out = append(out, lBase+n/nCount, vBase+(n%nCount)/tCount)
		if n%tCount != 0 {
			out = append(out, tBase+n%tCount)
		}
		return out
	}
	if d, ok := decomp[c]; ok {
		for _, n := range d {
			out = appendDecomposed(out, n)
		}
		return out
	}
	return append(out, c)
}
func composition(a, b rune) (rune, bool) {
	if a >= lBase && a < lBase+lCount && b >= vBase && b < vBase+vCount {
		return sBase + (a-lBase)*nCount + (b-vBase)*tCount, true
	}
	if a >= sBase && a < sBase+sCount && (a-sBase)%tCount == 0 && b > tBase && b < tBase+tCount {
		return a + (b - tBase), true
	}
	c, ok := compose[[2]rune{a, b}]
	return c, ok
}

// NFC expects a valid UTF-8 component bounded by the caller's path policy.
func NFC(s string) string {
	if ascii(s) {
		return s
	}
	return nfc(s)
}
func nfc(s string) string {
	decomposed := []rune{}
	for _, r := range s {
		decomposed = appendDecomposed(decomposed, r)
	}
	for i := 1; i < len(decomposed); i++ {
		class := ccc[decomposed[i]]
		if class == 0 {
			continue
		}
		for j := i; j > 0 && ccc[decomposed[j-1]] > class; j-- {
			decomposed[j-1], decomposed[j] = decomposed[j], decomposed[j-1]
		}
	}
	out := []rune{}
	starter := -1
	lastClass := 0
	for _, c := range decomposed {
		class := ccc[c]
		if starter >= 0 && (lastClass < class || lastClass == 0) {
			if combined, ok := composition(out[starter], c); ok {
				out[starter] = combined
				continue
			}
		}
		out = append(out, c)
		if class == 0 {
			starter = len(out) - 1
		}
		lastClass = class
	}
	return string(out)
}

// Fold applies Unicode 16 Default Full Case Folding (C/F only, never Turkic T).
func Fold(s string) string {
	if ascii(s) {
		return asciiFold(s)
	}
	return fullFold(s)
}
func fullFold(s string) string {
	out := []rune{}
	for _, r := range s {
		if v, ok := fold[r]; ok {
			out = append(out, v...)
		} else {
			out = append(out, r)
		}
	}
	return string(out)
}
func CollisionKey(s string) string {
	if ascii(s) {
		return asciiFold(s)
	}
	return NFC(Fold(NFC(s)))
}
