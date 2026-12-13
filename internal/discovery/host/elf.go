package host

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
)

const MaxELFInput = 8 << 20

var (
	ErrELFRead   = errors.New("cannot read ELF candidate")
	ErrELFSize   = errors.New("ELF candidate exceeds byte budget")
	ErrELFFormat = errors.New("invalid or unsupported ELF candidate")
)

type LibraryMetadata struct {
	Name string `json:"name"`
}

var cryptoLibraries = map[string]string{
	"libssl.so.3": "libssl.so.3", "libcrypto.so.3": "libcrypto.so.3",
	"libssl.so.1.1": "libssl.so.1.1", "libcrypto.so.1.1": "libcrypto.so.1.1",
	"libgnutls.so.30": "libgnutls.so.30", "libgcrypt.so.20": "libgcrypt.so.20",
	"libsodium.so.23": "libsodium.so.23", "libmbedcrypto.so.7": "libmbedcrypto.so.7",
}

// KnownLibraryName checks the detector's canonical output allowlist.
func KnownLibraryName(name string) bool {
	safe, ok := cryptoLibraries[name]
	return ok && safe == name
}

// InspectELFLibraries reads bounded ELF64 program metadata. It never loads
// binaries, resolves dependencies, or reports user-controlled library names.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func InspectELFLibraries(input io.Reader) ([]LibraryMetadata, error) {
	data, err := io.ReadAll(io.LimitReader(input, MaxELFInput+1))
	if err != nil {
		return nil, ErrELFRead
	}
	if len(data) > MaxELFInput {
		return nil, ErrELFSize
	}
	if len(data) < 64 || !bytes.HasPrefix(data, []byte(elf.ELFMAG)) ||
		data[elf.EI_CLASS] != byte(elf.ELFCLASS64) || data[elf.EI_VERSION] != byte(elf.EV_CURRENT) {
		return nil, ErrELFFormat
	}
	var order binary.ByteOrder
	switch elf.Data(data[elf.EI_DATA]) {
	case elf.ELFDATA2LSB:
		order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		order = binary.BigEndian
	default:
		return nil, ErrELFFormat
	}

	headerSize, count := order.Uint16(data[54:56]), order.Uint16(data[56:58])
	if count == 0 {
		return nil, nil
	}
	if headerSize != 56 || count > 128 {
		return nil, ErrELFFormat
	}
	headers, ok := elfSlice(data, order.Uint64(data[32:40]), uint64(count)*56)
	if !ok {
		return nil, ErrELFFormat
	}
	var dynamic []byte
	for i := 0; i < len(headers); i += 56 {
		h := headers[i : i+56]
		if elf.ProgType(order.Uint32(h[:4])) == elf.PT_DYNAMIC {
			if dynamic != nil {
				return nil, ErrELFFormat
			}
			dynamic, ok = elfSlice(data, order.Uint64(h[8:16]), order.Uint64(h[32:40]))
			if !ok || len(dynamic) == 0 || len(dynamic) > 4096*16 || len(dynamic)%16 != 0 {
				return nil, ErrELFFormat
			}
		}
	}
	if dynamic == nil {
		return nil, nil
	}

	var address, size uint64
	var offsets []uint64
	terminated := false
	for len(dynamic) > 0 && !terminated {
		tag, value := elf.DynTag(order.Uint64(dynamic[:8])), order.Uint64(dynamic[8:16]) //nolint:gosec // an out-of-range tag matches no case.
		dynamic = dynamic[16:]
		switch tag {
		case elf.DT_NULL:
			terminated = true
		case elf.DT_STRTAB:
			address = value
		case elf.DT_STRSZ:
			size = value
		case elf.DT_NEEDED:
			offsets = append(offsets, value)
		}
	}
	if !terminated {
		return nil, ErrELFFormat
	}
	if len(offsets) == 0 {
		return nil, nil
	}
	if size == 0 || size > 1<<20 {
		return nil, ErrELFFormat
	}

	for i := 0; i < len(headers); i += 56 {
		h := headers[i : i+56]
		start, length := order.Uint64(h[16:24]), order.Uint64(h[32:40])
		if elf.ProgType(order.Uint32(h[:4])) != elf.PT_LOAD || address < start || address-start >= length {
			continue
		}
		segment, ok := elfSlice(data, order.Uint64(h[8:16]), length)
		if !ok {
			return nil, ErrELFFormat
		}
		table, ok := elfSlice(segment, address-start, size)
		if !ok {
			return nil, ErrELFFormat
		}
		return elfDependencies(table, offsets)
	}
	return nil, ErrELFFormat
}

func elfSlice(data []byte, offset, size uint64) ([]byte, bool) {
	length := uint64(len(data))
	if offset > length || size > length-offset {
		return nil, false
	}
	return data[offset : offset+size], true
}

func elfDependencies(table []byte, offsets []uint64) ([]LibraryMetadata, error) {
	var facts []LibraryMetadata
	seen := make(map[string]bool)
	for _, offset := range offsets {
		if offset >= uint64(len(table)) {
			return nil, ErrELFFormat
		}
		end := min(offset+256, uint64(len(table)))
		name, _, terminated := bytes.Cut(table[offset:end], []byte{0})
		if !terminated {
			return nil, ErrELFFormat
		}
		if safe, ok := cryptoLibraries[string(name)]; ok && !seen[safe] {
			facts = append(facts, LibraryMetadata{Name: safe})
			seen[safe] = true
		}
	}
	return facts, nil
}
