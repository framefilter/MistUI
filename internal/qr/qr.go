// Package qr encodes short byte strings as QR codes (ISO/IEC 18004) and
// renders them as SVG. It covers exactly what the pairing link needs: byte
// mode, error-correction level M, versions 1–10 (up to 213 bytes). Written
// here rather than imported to keep the router binary's dependencies to
// what it already has; the tests check its output with an independent
// decoder.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// Code is an encoded symbol: Size×Size modules, true is dark.
type Code struct {
	Size    int
	Version int
	mods    []bool
}

// Dark reports whether the module at column x, row y is dark.
func (c *Code) Dark(x, y int) bool { return c.mods[y*c.Size+x] }

// ErrTooLong means the data does not fit in version 10 at level M.
var ErrTooLong = errors.New("qr: data too long")

// Per version (index = version), error-correction level M: EC codewords
// per block, and the blocks' data-codeword counts.
var levelM = [...]struct {
	ecPerBlock int
	blocks     []int
}{
	{},
	{10, []int{16}},
	{16, []int{28}},
	{26, []int{44}},
	{18, []int{32, 32}},
	{24, []int{43, 43}},
	{16, []int{27, 27, 27, 27}},
	{18, []int{31, 31, 31, 31}},
	{22, []int{38, 38, 39, 39}},
	{22, []int{36, 36, 36, 37, 37}},
	{26, []int{43, 43, 43, 43, 44}},
}

// Alignment pattern centres per version.
var alignment = [...][]int{
	nil, nil,
	{6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34},
	{6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
}

func dataCapacity(v int) int {
	n := 0
	for _, b := range levelM[v].blocks {
		n += b
	}
	return n
}

// Encode returns the smallest symbol holding data, with the mask that
// scores best under the standard's penalty rules.
func Encode(data []byte) (*Code, error) {
	ver := 0
	for v := 1; v < len(levelM); v++ {
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(data) <= 8*dataCapacity(v) {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, ErrTooLong
	}
	codewords := addECC(ver, bitstream(ver, data))

	var best *Code
	bestScore := -1
	for mask := 0; mask < 8; mask++ {
		c := build(ver, codewords, mask)
		if s := c.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = c, s
		}
	}
	return best, nil
}

// bitstream is the data codewords: mode, count, bytes, terminator, padding.
func bitstream(ver int, data []byte) []byte {
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(0b0100, 4) // byte mode
	if ver >= 10 {
		put(len(data), 16)
	} else {
		put(len(data), 8)
	}
	for _, b := range data {
		put(int(b), 8)
	}
	capBits := 8 * dataCapacity(ver)
	for i := 0; i < 4 && len(bits) < capBits; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	out := make([]byte, 0, capBits/8)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			if bits[i+j] {
				b |= 0x80 >> j
			}
		}
		out = append(out, b)
	}
	for pad := byte(0xEC); len(out) < capBits/8; pad ^= 0xEC ^ 0x11 {
		out = append(out, pad)
	}
	return out
}

// addECC splits the data into blocks, appends each block's Reed–Solomon
// codewords and interleaves the result as the symbol stores it.
func addECC(ver int, data []byte) []byte {
	spec := levelM[ver]
	gen := rsGenerator(spec.ecPerBlock)
	var blocks, ecs [][]byte
	off := 0
	for _, n := range spec.blocks {
		b := data[off : off+n]
		off += n
		blocks = append(blocks, b)
		ecs = append(ecs, rsRemainder(b, gen))
	}
	var out []byte
	for i := 0; ; i++ {
		more := false
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
				more = true
			}
		}
		if !more {
			break
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// --- GF(256), polynomial 0x11D ---

func gfMul(a, b byte) byte {
	var r byte
	for i := 7; i >= 0; i-- {
		hi := r & 0x80
		r <<= 1
		if hi != 0 {
			r ^= 0x1D
		}
		if b>>i&1 == 1 {
			r ^= a
		}
	}
	return r
}

// rsGenerator returns the coefficients (highest degree first, leading 1
// omitted) of Π (x − α^i), i = 0..degree-1.
func rsGenerator(degree int) []byte {
	g := make([]byte, degree)
	g[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			g[j] = gfMul(g[j], root)
			if j+1 < degree {
				g[j] ^= g[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return g
}

func rsRemainder(data, gen []byte) []byte {
	r := make([]byte, len(gen))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(gen[i], f)
		}
	}
	return r
}

// --- symbol layout ---

type grid struct {
	size      int
	mods, fun []bool // module colour; whether it is a function pattern
}

func (g *grid) set(x, y int, dark bool) {
	g.mods[y*g.size+x] = dark
	g.fun[y*g.size+x] = true
}

func build(ver int, codewords []byte, mask int) *Code {
	size := 17 + 4*ver
	g := &grid{size: size, mods: make([]bool, size*size), fun: make([]bool, size*size)}

	for i := 0; i < size; i++ { // timing patterns
		g.set(6, i, i%2 == 0)
		g.set(i, 6, i%2 == 0)
	}
	g.finder(3, 3)
	g.finder(size-4, 3)
	g.finder(3, size-4)
	al := alignment[ver]
	for i, ax := range al {
		for j, ay := range al {
			// Not over the finder patterns.
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue
			}
			g.align(ax, ay)
		}
	}
	g.format(0) // reserve the format areas; the real bits go in last
	g.version(ver)

	// Codewords in the zigzag: two-module columns, right to left,
	// alternating upward and downward, skipping the vertical timing line.
	i, total := 0, len(codewords)*8
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := (right+1)&2 == 0
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if upward {
					y = size - 1 - vert
				}
				if g.fun[y*size+x] || i >= total {
					continue
				}
				g.mods[y*size+x] = codewords[i>>3]>>(7-i&7)&1 == 1
				i++
			}
		}
	}
	// Remainder bits stay light.

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if !g.fun[y*size+x] && maskBit(mask, x, y) {
				g.mods[y*size+x] = !g.mods[y*size+x]
			}
		}
	}
	g.format(mask)
	return &Code{Size: size, Version: ver, mods: g.mods}
}

func (g *grid) finder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || y < 0 || x >= g.size || y >= g.size {
				continue
			}
			d := max(abs(dx), abs(dy)) // ring: 0..1 dark, 2 light, 3 dark, 4 separator
			g.set(x, y, d != 2 && d != 4)
		}
	}
}

func (g *grid) align(cx, cy int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			g.set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
		}
	}
}

// format writes the 15 format bits (level M, mask) in both copies, plus
// the dark module.
func (g *grid) format(mask int) {
	data := 0<<3 | mask // level M is 0b00
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	n := g.size
	for i := 0; i <= 5; i++ {
		g.set(8, i, bit(i))
	}
	g.set(8, 7, bit(6))
	g.set(8, 8, bit(7))
	g.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		g.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		g.set(n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		g.set(8, n-15+i, bit(i))
	}
	g.set(8, n-8, true)
}

// version writes the 18-bit version information (versions 7 and up).
func (g *grid) version(ver int) {
	if ver < 7 {
		return
	}
	rem := ver
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	bits := ver<<12 | rem
	for i := 0; i < 18; i++ {
		dark := bits>>i&1 == 1
		a, b := g.size-11+i%3, i/3
		g.set(a, b, dark)
		g.set(b, a, dark)
	}
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

// penalty scores a masked symbol (lower is easier to read): long runs,
// 2×2 blocks, finder-like patterns and an unbalanced dark ratio.
func (c *Code) penalty() int {
	n := c.Size
	score := 0
	at := func(x, y int, col bool) bool {
		if col {
			return c.Dark(y, x)
		}
		return c.Dark(x, y)
	}
	for _, col := range []bool{false, true} {
		for y := 0; y < n; y++ {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, col) == at(x-1, y, col) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			for x := 0; x+11 <= n; x++ {
				var p int
				for k := 0; k < 11; k++ {
					p <<= 1
					if at(x+k, y, col) {
						p |= 1
					}
				}
				if p == 0b10111010000 || p == 0b00001011101 {
					score += 40
				}
			}
		}
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			d := c.Dark(x, y)
			if d {
				dark++
			}
			if x+1 < n && y+1 < n && d == c.Dark(x+1, y) && d == c.Dark(x, y+1) && d == c.Dark(x+1, y+1) {
				score += 3
			}
		}
	}
	total := n * n
	score += (abs(dark*20-total*10)+total-1)/total*10 - 10
	return score
}

// SVG renders the symbol, dark on white with the standard 4-module quiet
// zone, scaling to whatever box it is placed in.
func (c *Code) SVG() string {
	const quiet = 4
	full := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, full, full)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, full, full)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.Dark(x, y) {
				continue
			}
			// Merge a horizontal run into one rectangle.
			run := 1
			for x+run < c.Size && c.Dark(x+run, y) {
				run++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x+quiet, y+quiet, run, run)
			x += run - 1
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
