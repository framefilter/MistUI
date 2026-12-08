package maint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// A fake router root: proc/mtd naming the partitions, dev/mtdN holding them.
func fakeFlash(t *testing.T, uboot, env []byte) string {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	os.MkdirAll(filepath.Join(root, "dev"), 0o755)
	mtd := "dev:    size   erasesize  name\n" +
		`mtd0: 00030000 00010000 "u-boot"` + "\n" +
		`mtd1: 00010000 00010000 "u-boot-env"` + "\n" +
		`mtd2: 00010000 00010000 "factory"` + "\n" +
		`mtd3: 00fb0000 00010000 "firmware"` + "\n"
	os.WriteFile(filepath.Join(root, "proc/mtd"), []byte(mtd), 0o644)
	os.WriteFile(filepath.Join(root, "dev/mtd0"), uboot, 0o600)
	os.WriteFile(filepath.Join(root, "dev/mtd1"), env, 0o600)
	return root
}

func pad(img []byte, size int, b byte) []byte {
	return append(append([]byte{}, img...), bytes.Repeat([]byte{b}, size-len(img))...)
}

// A stand-in build registered for the test; padding either way matches.
func withKnown(t *testing.T, img []byte, kind, name string) string {
	sum := sha256.Sum256(img)
	h := hex.EncodeToString(sum[:])
	knownBootloaders[h] = knownBoot{kind, name}
	t.Cleanup(func() { delete(knownBootloaders, h) })
	return h
}

func TestBootloaderRecognised(t *testing.T) {
	img := []byte("U-Boot 2026.10 mistui\x01\x02\x03")
	h := withKnown(t, img, BootMistUI, "MistUI U-Boot test")
	blank := bytes.Repeat([]byte{0xff}, 0x10000)
	for _, padByte := range []byte{0xff, 0x00} {
		b := CheckBootloader(fakeFlash(t, pad(img, 0x30000, padByte), blank))
		if b.Kind != BootMistUI || b.Name != "MistUI U-Boot test" || b.SHA256 != h || b.EnvWritten || b.Error != "" {
			t.Fatalf("padding %#x: %+v", padByte, b)
		}
	}
	// The dev Mango's environment partition is all zeros: also blank.
	if b := CheckBootloader(fakeFlash(t, pad(img, 0x30000, 0xff), make([]byte, 0x10000))); b.EnvWritten {
		t.Fatalf("zeroed env reported written: %+v", b)
	}
}

func TestBootloaderChanged(t *testing.T) {
	img := []byte("U-Boot 2026.10 mistui\x01\x02\x03")
	withKnown(t, img, BootMistUI, "MistUI U-Boot test")
	blank := bytes.Repeat([]byte{0xff}, 0x10000)

	// One byte different, or something appended after the image.
	patched := append([]byte{}, img...)
	patched[3] ^= 1
	for name, flash := range map[string][]byte{
		"patched":  pad(patched, 0x30000, 0xff),
		"appended": pad(append(append([]byte{}, img...), "\xff\xffextra"...), 0x30000, 0xff),
	} {
		b := CheckBootloader(fakeFlash(t, flash, blank))
		if b.Kind != BootUnknown || b.Name != "" || b.SHA256 == "" {
			t.Errorf("%s: %+v, want unknown with its hash", name, b)
		}
	}

	env := pad([]byte("\x12\x34\x56\x78bootcmd=tftp; bootm\x00\x00"), 0x10000, 0xff)
	if b := CheckBootloader(fakeFlash(t, pad(img, 0x30000, 0xff), env)); !b.EnvWritten || b.Kind != BootMistUI {
		t.Fatalf("written env: %+v", b)
	}
}

func TestBootloaderVendorMango(t *testing.T) {
	k, ok := knownBootloaders["ac025acb3bed87633c7f0510e0f978b9e8dda503dc0de53771d327b80325ce34"]
	if !ok || k.kind != BootVendor {
		t.Fatalf("dev Mango's factory U-Boot not listed as vendor: %+v", k)
	}
}

func TestBootloaderUnreadable(t *testing.T) {
	if b := CheckBootloader(t.TempDir()); b.Kind != BootUnreadable || b.Error == "" {
		t.Fatalf("no /proc/mtd: %+v", b)
	}
	if b := CheckBootloader(fakeFlash(t, bytes.Repeat([]byte{0xff}, 0x30000), nil)); b.Kind != BootUnreadable {
		t.Fatalf("erased u-boot partition: %+v", b)
	}
}
