// Command lipo joins macOS programs for several processors into one universal
// ("fat") file, like Apple's lipo -create, so it can run on any system:
//
//	go run ./tools/lipo -out vpncheck vpncheck-amd64 vpncheck-arm64
//
// The format is a big-endian header (magic 0xcafebabe, count, then
// cputype/cpusubtype/offset/size/align per slice) followed by the unchanged
// Mach-O slices, each aligned to 16 KiB. The slices keep their own code
// signatures (Go signs arm64 binaries ad hoc).
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
)

const (
	fatMagic = 0xcafebabe
	machO64  = 0xfeedfacf // little-endian 64-bit Mach-O
	alignLog = 14         // 2^14 = 16 KiB, the page size of arm64 macOS
)

type slice struct {
	data            []byte
	cputype, cpusub uint32
	offset, size    uint32
}

func main() {
	out := flag.String("out", "", "universal file to write")
	flag.Parse()
	if *out == "" || flag.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "usage: lipo -out universal thin1 thin2 ...")
		os.Exit(2)
	}
	if err := create(*out, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "lipo:", err)
		os.Exit(1)
	}
}

func create(out string, inputs []string) error {
	var slices []slice
	for _, in := range inputs {
		b, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		if len(b) < 12 || binary.LittleEndian.Uint32(b) != machO64 {
			return errors.New(in + ": not a 64-bit Mach-O file")
		}
		slices = append(slices, slice{data: b, cputype: binary.LittleEndian.Uint32(b[4:]), cpusub: binary.LittleEndian.Uint32(b[8:]) &^ 0xff000000})
	}
	const align = 1 << alignLog
	offset := uint32(8 + 20*len(slices))
	for i := range slices {
		offset = (offset + align - 1) &^ (align - 1)
		slices[i].offset = offset
		slices[i].size = uint32(len(slices[i].data))
		offset += slices[i].size
	}
	buf := make([]byte, offset)
	binary.BigEndian.PutUint32(buf[0:], fatMagic)
	binary.BigEndian.PutUint32(buf[4:], uint32(len(slices)))
	for i, s := range slices {
		h := buf[8+20*i:]
		binary.BigEndian.PutUint32(h[0:], s.cputype)
		binary.BigEndian.PutUint32(h[4:], s.cpusub)
		binary.BigEndian.PutUint32(h[8:], s.offset)
		binary.BigEndian.PutUint32(h[12:], s.size)
		binary.BigEndian.PutUint32(h[16:], alignLog)
		copy(buf[s.offset:], s.data)
	}
	return os.WriteFile(out, buf, 0o755)
}
