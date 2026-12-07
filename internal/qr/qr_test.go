package qr

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// png renders the symbol at scale pixels per module with a quiet zone.
func (c *Code) png(t *testing.T, scale int) []byte {
	t.Helper()
	full := (c.Size + 8) * scale
	img := image.NewGray(image.Rect(0, 0, full, full))
	for y := 0; y < full; y++ {
		for x := 0; x < full; x++ {
			mx, my := x/scale-4, y/scale-4
			v := uint8(255)
			if mx >= 0 && my >= 0 && mx < c.Size && my < c.Size && c.Dark(mx, my) {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestDecodesWithZbar checks the encoder against an independent decoder
// (zbarimg, from zbar-tools) for every version it can produce. Skipped
// where zbarimg is not installed.
func TestDecodesWithZbar(t *testing.T) {
	zbar, err := exec.LookPath("zbarimg")
	if err != nil {
		t.Skip("zbarimg not installed (apt install zbar-tools)")
	}
	token := make([]byte, 16)
	_, _ = rand.Read(token)
	inputs := []string{
		"",
		"A",
		"https://mist.lan/#pair=" + base64.RawURLEncoding.EncodeToString(token),
	}
	// One input that just fits each version, and one that just doesn't
	// fit the version before (so every version and mask path runs).
	for v := 1; v <= 10; v++ {
		count := 8
		if v >= 10 {
			count = 16
		}
		n := (8*dataCapacity(v) - 4 - count) / 8
		inputs = append(inputs, strings.Repeat("x", n))
		if v > 1 {
			inputs = append(inputs, strings.Repeat("y", (8*dataCapacity(v-1)-4-8)/8+1))
		}
	}
	inputs = append(inputs, "ünïcødé ✓ bytes")

	dir := t.TempDir()
	seen := map[int]bool{}
	for i, in := range inputs {
		c, err := Encode([]byte(in))
		if err != nil {
			t.Fatalf("Encode(%d bytes): %v", len(in), err)
		}
		seen[c.Version] = true
		f := filepath.Join(dir, "q.png")
		if err := os.WriteFile(f, c.png(t, 4), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(zbar, "--raw", "-q", "-Sbinary", f).Output()
		if err != nil {
			t.Fatalf("input %d (%d bytes, v%d): zbarimg found nothing: %v", i, len(in), c.Version, err)
		}
		if got := strings.TrimSuffix(string(out), "\n"); got != in {
			t.Fatalf("input %d (v%d): decoded %q, want %q", i, c.Version, got, in)
		}
	}
	for v := 1; v <= 10; v++ {
		if !seen[v] {
			t.Errorf("version %d never exercised", v)
		}
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(make([]byte, 214)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("214 bytes: %v, want ErrTooLong", err)
	}
	if _, err := Encode(make([]byte, 213)); err != nil {
		t.Fatalf("213 bytes: %v", err)
	}
}

func TestSVG(t *testing.T) {
	c, _ := Encode([]byte("https://mist.lan/"))
	s := c.SVG()
	if !strings.HasPrefix(s, "<svg ") || !strings.HasSuffix(s, "</svg>") || !strings.Contains(s, `viewBox="0 0 33 33"`) {
		t.Fatalf("SVG: %.120s…", s)
	}
}
