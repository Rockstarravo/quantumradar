package host

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func elfFixture(order binary.ByteOrder, name string) []byte {
	data := make([]byte, 320)
	copy(data, elf.ELFMAG)
	data[elf.EI_CLASS], data[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.EV_CURRENT)
	data[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	if order == binary.BigEndian {
		data[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	order.PutUint64(data[32:], 64)
	order.PutUint16(data[54:], 56)
	order.PutUint16(data[56:], 2)
	load, dynamic := data[64:120], data[120:176]
	order.PutUint32(load, uint32(elf.PT_LOAD))
	order.PutUint64(load[16:], 0x1000)
	order.PutUint64(load[32:], uint64(len(data)))
	order.PutUint32(dynamic, uint32(elf.PT_DYNAMIC))
	order.PutUint64(dynamic[8:], 176)
	order.PutUint64(dynamic[32:], 80)
	set := func(i int, tag elf.DynTag, value uint64) {
		order.PutUint64(data[176+i*16:], uint64(tag))
		order.PutUint64(data[184+i*16:], value)
	}
	set(0, elf.DT_STRTAB, 0x1100)
	set(1, elf.DT_STRSZ, 64)
	set(2, elf.DT_NEEDED, 0)
	set(3, elf.DT_NEEDED, 0)
	set(4, elf.DT_NULL, 0)
	copy(data[256:], name)
	return data
}

func TestELFLinkedEvidenceAllowlist(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		facts, err := InspectELFLibraries(bytes.NewReader(elfFixture(order, "libcrypto.so.3")))
		if err != nil || len(facts) != 1 || facts[0].Name != "libcrypto.so.3" {
			t.Fatalf("unexpected linked evidence: %+v, %v", facts, err)
		}
		facts, err = InspectELFLibraries(bytes.NewReader(elfFixture(order, "/synthetic-secret/libcrypto.so.3")))
		wire, marshalErr := json.Marshal(facts)
		if err != nil || marshalErr != nil || len(facts) != 0 || strings.Contains(string(wire), "synthetic") {
			t.Fatalf("unexpected unknown evidence: %s, %v", wire, err)
		}
	}
}

func TestELFRejectsMalformedBounds(t *testing.T) {
	data := elfFixture(binary.LittleEndian, "libssl.so.3")
	brokenOffset := bytes.Clone(data)
	binary.LittleEndian.PutUint64(brokenOffset[32:], ^uint64(0))
	badString := bytes.Clone(data)
	binary.LittleEndian.PutUint64(badString[216:], 64)
	for _, input := range [][]byte{data[:4], data[:190], brokenOffset, badString} {
		facts, err := InspectELFLibraries(bytes.NewReader(input))
		if facts != nil || err != ErrELFFormat {
			t.Fatalf("unexpected malformed ELF outcome: %+v, %v", facts, err)
		}
	}
}

func FuzzInspectELFLibraries(f *testing.F) {
	f.Add(elfFixture(binary.LittleEndian, "libcrypto.so.3"))
	f.Add(elfFixture(binary.BigEndian, "synthetic-secret"))
	f.Fuzz(func(t *testing.T, input []byte) {
		facts, err := InspectELFLibraries(bytes.NewReader(input))
		if err != nil && facts != nil {
			t.Fatalf("failed ELF parse returned metadata: %+v", facts)
		}
		for _, fact := range facts {
			if cryptoLibraries[fact.Name] != fact.Name {
				t.Fatalf("unexpected ELF metadata: %+v", fact)
			}
		}
	})
}
