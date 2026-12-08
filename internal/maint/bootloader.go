package maint

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The bootloader check (DESIGN.md §6): read the u-boot partition and say
// whether it is a build MistUI knows. Reading from the running system
// trusts that system, so this catches a swapped or modified bootloader on
// a router whose OS is still ours, not one built to hide; a programmer on
// the flash chip is the independent check (scripts/check-bootloader.py).

// Bootloader kinds.
const (
	// BootMistUI: a MistUI build. Its console takes no commands and its
	// recovery mode writes only the firmware.
	BootMistUI = "mistui"
	// BootVendor: the manufacturer's, recognised. Its serial console and
	// recovery page are open to anyone holding the router.
	BootVendor = "vendor"
	// BootUnknown: none MistUI knows. It may have been replaced.
	BootUnknown = "unknown"
	// BootUnreadable: no u-boot partition, or it could not be read.
	BootUnreadable = "unreadable"
)

// Bootloader is what the check found.
type Bootloader struct {
	Kind string `json:"kind"`
	// Name of the recognised build; empty otherwise.
	Name string `json:"name,omitempty"`
	// SHA256 of the bootloader with its padding removed: what to compare
	// against a programmer dump or another unit.
	SHA256 string `json:"sha256,omitempty"`
	// EnvWritten: the u-boot-env partition holds something. The builds
	// MistUI knows run on built-in defaults and never write it; a written
	// one can change what boots.
	EnvWritten bool   `json:"envWritten"`
	Error      string `json:"error,omitempty"`
}

type knownBoot struct{ kind, name string }

// knownBootloaders maps sha256 (padding stripped) to the build. Vendor
// entries are recognised, not verified: their source isn't published, so
// a match says "the same as a factory unit", nothing more.
var knownBootloaders = map[string]knownBoot{
	// GL-MT300N-V2 (Mango) factory build, "U-Boot 1.1.3 (Apr 26 2018 -
	// 15:30:15)", read from the dev unit 2026-12-07. Not the build in
	// GL.iNet's published source.
	"ac025acb3bed87633c7f0510e0f978b9e8dda503dc0de53771d327b80325ce34": {BootVendor, "GL.iNet factory U-Boot (2018)"},
}

// classifyBootloader checks the u-boot and u-boot-env partition contents.
func classifyBootloader(uboot, env []byte) Bootloader {
	used := trimPadding(uboot)
	sum := sha256.Sum256(used)
	b := Bootloader{Kind: BootUnknown, SHA256: hex.EncodeToString(sum[:])}
	if len(used) == 0 {
		b.Kind, b.SHA256, b.Error = BootUnreadable, "", "the u-boot partition is blank"
	} else if k, ok := knownBootloaders[b.SHA256]; ok {
		b.Kind, b.Name = k.kind, k.name
	}
	b.EnvWritten = env != nil && len(trimPadding(env)) > 0
	return b
}

// trimPadding drops the erased (0xff) or zero-filled tail after the image.
// Factory-programmed chips can be padded either way.
func trimPadding(p []byte) []byte {
	p = bytes.TrimRight(p, "\xff")
	return bytes.TrimRight(p, "\x00")
}

// mtdByName finds the /dev/mtdN for each named partition in /proc/mtd.
func mtdByName(procMtd io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(procMtd)
	for sc.Scan() {
		// mtd0: 00030000 00010000 "u-boot"
		f := strings.Fields(sc.Text())
		if len(f) != 4 || !strings.HasPrefix(f[0], "mtd") {
			continue
		}
		out[strings.Trim(f[3], `"`)] = strings.TrimSuffix(f[0], ":")
	}
	return out
}

// CheckBootloader reads the partitions and classifies them. root is "/"
// on the router; tests point it at a directory holding proc/mtd and dev/.
func CheckBootloader(root string) Bootloader {
	fail := func(err error) Bootloader { return Bootloader{Kind: BootUnreadable, Error: err.Error()} }
	f, err := os.Open(filepath.Join(root, "proc/mtd"))
	if err != nil {
		return fail(err)
	}
	parts := mtdByName(f)
	f.Close()
	dev, ok := parts["u-boot"]
	if !ok {
		return fail(fmt.Errorf("no u-boot partition"))
	}
	// The partition is 192 KB on the Mango; 4 MB bounds a surprise.
	read := func(dev string) ([]byte, error) {
		f, err := os.Open(filepath.Join(root, "dev", dev))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, 4<<20))
	}
	uboot, err := read(dev)
	if err != nil {
		return fail(err)
	}
	var env []byte
	if dev, ok := parts["u-boot-env"]; ok {
		if env, err = read(dev); err != nil {
			b := classifyBootloader(uboot, nil)
			b.Error = "u-boot-env: " + err.Error()
			return b
		}
	}
	return classifyBootloader(uboot, env)
}
