package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

func decodeUTF16Z(b []byte) (string, int) {
	var units []uint16
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i : i+2])
		if u == 0 {
			return string(utf16.Decode(units)), i + 2
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units)), len(b)
}

type parsedResource struct {
	TypeID uint32
	ResID  uint32
	LangID uint32
	Data   []byte
}

func walkRsrc(t *testing.T, rsrc []byte) []parsedResource {
	t.Helper()

	readDir := func(off uint32) []struct {
		id  uint32
		val uint32
	} {
		if int(off)+16 > len(rsrc) {
			t.Fatalf("directory at %d out of range", off)
		}
		numNamed := binary.LittleEndian.Uint16(rsrc[off+12 : off+14])
		numID := binary.LittleEndian.Uint16(rsrc[off+14 : off+16])
		if numNamed != 0 {
			t.Fatalf("unexpected named entries: %d", numNamed)
		}
		total := int(numID)
		entries := make([]struct {
			id  uint32
			val uint32
		}, total)
		var prevID uint32
		for i := 0; i < total; i++ {
			eOff := int(off) + 16 + i*8
			if eOff+8 > len(rsrc) {
				t.Fatalf("directory entry out of range")
			}
			id := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
			val := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
			if i > 0 && id <= prevID {
				t.Fatalf("directory entries not strictly ascending: %d after %d", id, prevID)
			}
			prevID = id
			entries[i] = struct {
				id  uint32
				val uint32
			}{id: id, val: val}
		}
		return entries
	}

	var out []parsedResource
	for _, typeEnt := range readDir(0) {
		if typeEnt.val&0x80000000 == 0 {
			t.Fatalf("type entry %d does not point to directory", typeEnt.id)
		}
		for _, idEnt := range readDir(typeEnt.val &^ 0x80000000) {
			if idEnt.val&0x80000000 == 0 {
				t.Fatalf("id entry %d does not point to directory", idEnt.id)
			}
			for _, langEnt := range readDir(idEnt.val &^ 0x80000000) {
				if langEnt.val&0x80000000 != 0 {
					t.Fatalf("lang entry %d points to directory instead of data", langEnt.id)
				}
				dOff := langEnt.val
				if int(dOff)+16 > len(rsrc) {
					t.Fatalf("data entry at %d out of range", dOff)
				}
				dataOff := binary.LittleEndian.Uint32(rsrc[dOff : dOff+4])
				dataSize := binary.LittleEndian.Uint32(rsrc[dOff+4 : dOff+8])
				if int(dataOff)+int(dataSize) > len(rsrc) {
					t.Fatalf("resource payload [%d:+%d] out of range (rsrc len=%d)", dataOff, dataSize, len(rsrc))
				}
				out = append(out, parsedResource{
					TypeID: typeEnt.id,
					ResID:  idEnt.id,
					LangID: langEnt.id,
					Data:   rsrc[dataOff : dataOff+dataSize],
				})
			}
		}
	}
	return out
}

func TestGenerateSysoArchitecturesAndDeterminism(t *testing.T) {
	rcPath := filepath.Join("..", "app.rc")
	manifestWant, err := os.ReadFile(filepath.Join("..", "app.manifest"))
	if err != nil {
		t.Fatalf("read app.manifest: %v", err)
	}
	icoRaw, err := os.ReadFile(filepath.Join("..", "..", "icons", "favicon.ico"))
	if err != nil {
		t.Fatalf("read favicon.ico: %v", err)
	}
	icoEntries, err := parseICO(icoRaw)
	if err != nil {
		t.Fatalf("parseICO: %v", err)
	}
	if len(icoEntries) != 7 {
		t.Fatalf("expected 7 icon entries, got %d", len(icoEntries))
	}

	arches := []struct {
		name      string
		machine   uint16
		relocType uint16
	}{
		{name: "amd64", machine: 0x8664, relocType: 0x0003},
		{name: "arm64", machine: 0xAA64, relocType: 0x0002},
		{name: "386", machine: 0x014c, relocType: 0x0007},
	}

	for _, tc := range arches {
		t.Run(tc.name, func(t *testing.T) {
			b1, err := generateSyso(rcPath, tc.name, "", "", "", false)
			if err != nil {
				t.Fatalf("generateSyso: %v", err)
			}
			b2, err := generateSyso(rcPath, tc.name, "", "", "", false)
			if err != nil {
				t.Fatalf("generateSyso repeat: %v", err)
			}
			if !bytes.Equal(b1, b2) {
				t.Fatalf("non-deterministic .syso output for %s", tc.name)
			}

			// Verify COFF FileHeader (20 bytes)
			machine := binary.LittleEndian.Uint16(b1[0:2])
			numSec := binary.LittleEndian.Uint16(b1[2:4])
			symPtr := binary.LittleEndian.Uint32(b1[8:12])
			numSym := binary.LittleEndian.Uint32(b1[12:16])
			if machine != tc.machine || numSec != 1 || numSym != 1 {
				t.Fatalf("unexpected COFF header: machine=0x%x sec=%d sym=%d", machine, numSec, numSym)
			}

			// Verify .rsrc SectionHeader (40 bytes at offset 20)
			secName := string(bytes.TrimRight(b1[20:28], "\x00"))
			rawSize := binary.LittleEndian.Uint32(b1[36:40])
			rawPtr := binary.LittleEndian.Uint32(b1[40:44])
			relPtr := binary.LittleEndian.Uint32(b1[44:48])
			numRel := binary.LittleEndian.Uint16(b1[52:54])
			if secName != ".rsrc" || rawPtr != 60 || numRel != 10 {
				t.Fatalf("unexpected section header: name=%q rawPtr=%d numRel=%d", secName, rawPtr, numRel)
			}
			if symPtr != relPtr+uint32(numRel)*10 {
				t.Fatalf("unexpected symbol table offset: got %d want %d", symPtr, relPtr+uint32(numRel)*10)
			}

			// Verify all relocations target .rsrc symbol 0 with expected relocType
			for i := 0; i < int(numRel); i++ {
				off := int(relPtr) + i*10
				symIdx := binary.LittleEndian.Uint32(b1[off+4 : off+8])
				rType := binary.LittleEndian.Uint16(b1[off+8 : off+10])
				if symIdx != 0 || rType != tc.relocType {
					t.Fatalf("reloc %d mismatch: sym=%d type=0x%x", i, symIdx, rType)
				}
			}

			// Verify symbol table entry
			if string(bytes.TrimRight(b1[symPtr:symPtr+8], "\x00")) != ".rsrc" {
				t.Fatalf("unexpected symbol name")
			}

			rsrc := b1[rawPtr : rawPtr+rawSize]
			resources := walkRsrc(t, rsrc)
			if len(resources) != 10 {
				t.Fatalf("expected 10 resources (7 icons + group + version + manifest), got %d", len(resources))
			}

			var gotManifest []byte
			var gotGroup []byte
			var gotVersion []byte
			iconCount := 0
			for _, res := range resources {
				switch res.TypeID {
				case rtIcon:
					idx := int(res.ResID) - 1
					if idx < 0 || idx >= len(icoEntries) {
						t.Fatalf("unexpected icon ID %d", res.ResID)
					}
					if !bytes.Equal(res.Data, icoEntries[idx].Data) {
						t.Fatalf("icon %d payload mismatch", res.ResID)
					}
					iconCount++
				case rtGroupIcon:
					gotGroup = res.Data
				case rtVersion:
					gotVersion = res.Data
				case rtManifest:
					gotManifest = res.Data
				default:
					t.Fatalf("unexpected resource type %d", res.TypeID)
				}
			}

			if iconCount != 7 {
				t.Fatalf("expected 7 RT_ICON resources, got %d", iconCount)
			}
			if !bytes.Equal(gotManifest, manifestWant) {
				t.Fatalf("manifest payload mismatch")
			}

			// Verify RT_GROUP_ICON header & icon IDs 1..7
			if len(gotGroup) != 6+7*14 {
				t.Fatalf("unexpected RT_GROUP_ICON size: %d", len(gotGroup))
			}
			if binary.LittleEndian.Uint16(gotGroup[2:4]) != 1 || binary.LittleEndian.Uint16(gotGroup[4:6]) != 7 {
				t.Fatalf("unexpected RT_GROUP_ICON header")
			}
			for i := 0; i < 7; i++ {
				id := binary.LittleEndian.Uint16(gotGroup[6+i*14+12 : 6+i*14+14])
				if id != uint16(i+1) {
					t.Fatalf("group icon entry %d has id %d, want %d", i, id, i+1)
				}
			}

			// Verify VS_VERSIONINFO
			verifyVersionPayload(t, gotVersion, map[string]string{
				"CompanyName":      "Pavel Stsefanovich",
				"FileDescription":  "Simple Password Manager",
				"FileVersion":      "2.0.0.0",
				"InternalName":     "SimplePasswordManager",
				"LegalCopyright":   "MIT License",
				"OriginalFilename": "SimplePasswordManager.exe",
				"ProductName":      "Simple Password Manager",
				"ProductVersion":   "2.0.0.0",
			})
		})
	}
}

func verifyVersionPayload(t *testing.T, data []byte, wantStrings map[string]string) {
	t.Helper()
	if len(data) < 92 {
		t.Fatalf("VS_VERSIONINFO too short: %d", len(data))
	}
	totalLen := binary.LittleEndian.Uint16(data[0:2])
	valLen := binary.LittleEndian.Uint16(data[2:4])
	wType := binary.LittleEndian.Uint16(data[4:6])
	if int(totalLen) != len(data) || valLen != 52 || wType != 0 {
		t.Fatalf("unexpected root header: len=%d (actual=%d) valLen=%d wType=%d", totalLen, len(data), valLen, wType)
	}
	key, keyLen := decodeUTF16Z(data[6:])
	if key != "VS_VERSION_INFO" {
		t.Fatalf("unexpected root key %q", key)
	}
	pos := 6 + keyLen
	for pos%4 != 0 {
		pos++
	}
	sig := binary.LittleEndian.Uint32(data[pos : pos+4])
	fvMS := binary.LittleEndian.Uint32(data[pos+8 : pos+12])
	fvLS := binary.LittleEndian.Uint32(data[pos+12 : pos+16])
	if sig != 0xFEEF04BD || fvMS != 0x00020000 || fvLS != 0 {
		t.Fatalf("unexpected VS_FIXEDFILEINFO: sig=0x%x fvMS=0x%x fvLS=0x%x", sig, fvMS, fvLS)
	}
	pos += 52

	got := make(map[string]string)
	foundTranslation := false
	for pos < len(data) {
		for pos%4 != 0 {
			pos++
		}
		blkLen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		blkEnd := pos + blkLen
		blkKey, kBytes := decodeUTF16Z(data[pos+6 : blkEnd])
		cPos := pos + 6 + kBytes
		for cPos%4 != 0 {
			cPos++
		}
		switch blkKey {
		case "StringFileInfo":
			stLen := int(binary.LittleEndian.Uint16(data[cPos : cPos+2]))
			stKey, stKBytes := decodeUTF16Z(data[cPos+6 : cPos+stLen])
			if stKey != "040904b0" {
				t.Fatalf("unexpected StringTable key %q", stKey)
			}
			sPos := cPos + 6 + stKBytes
			for sPos%4 != 0 {
				sPos++
			}
			for sPos < cPos+stLen {
				for sPos%4 != 0 {
					sPos++
				}
				sLen := int(binary.LittleEndian.Uint16(data[sPos : sPos+2]))
				sValWords := int(binary.LittleEndian.Uint16(data[sPos+2 : sPos+4]))
				sType := binary.LittleEndian.Uint16(data[sPos+4 : sPos+6])
				if sType != 1 {
					t.Fatalf("expected wType=1 for string entry, got %d", sType)
				}
				sKey, sKBytes := decodeUTF16Z(data[sPos+6 : sPos+sLen])
				vStart := sPos + 6 + sKBytes
				for vStart%4 != 0 {
					vStart++
				}
				sVal, vBytes := decodeUTF16Z(data[vStart : sPos+sLen])
				if sValWords != vBytes/2 {
					t.Fatalf("string %q wValueLength=%d, want %d UTF-16 words", sKey, sValWords, vBytes/2)
				}
				got[sKey] = sVal
				sPos += sLen
			}
		case "VarFileInfo":
			vLen := int(binary.LittleEndian.Uint16(data[cPos : cPos+2]))
			vValLen := binary.LittleEndian.Uint16(data[cPos+2 : cPos+4])
			vType := binary.LittleEndian.Uint16(data[cPos+4 : cPos+6])
			vKey, vKBytes := decodeUTF16Z(data[cPos+6 : cPos+vLen])
			if vKey != "Translation" || vValLen != 4 || vType != 0 {
				t.Fatalf("unexpected Var block: key=%q valLen=%d type=%d", vKey, vValLen, vType)
			}
			tOff := cPos + 6 + vKBytes
			for tOff%4 != 0 {
				tOff++
			}
			lang := binary.LittleEndian.Uint16(data[tOff : tOff+2])
			charset := binary.LittleEndian.Uint16(data[tOff+2 : tOff+4])
			if lang != 0x0409 || charset != 0x04b0 {
				t.Fatalf("unexpected Translation: 0x%04x, 0x%04x", lang, charset)
			}
			foundTranslation = true
		default:
			t.Fatalf("unexpected child block %q", blkKey)
		}
		pos = blkEnd
	}

	if !foundTranslation {
		t.Fatalf("missing VarFileInfo/Translation")
	}
	if len(got) != len(wantStrings) {
		t.Fatalf("got %d strings, want %d: %v", len(got), len(wantStrings), got)
	}
	for k, wantV := range wantStrings {
		if got[k] != wantV {
			t.Fatalf("string %q = %q, want %q", k, got[k], wantV)
		}
	}
}

func TestGenerateSysoOverridesAndNoIcon(t *testing.T) {
	rcPath := filepath.Join("..", "app.rc")
	b, err := generateSyso(rcPath, "amd64", "Simple Password Manager CLI", "spm", "spm.exe", true)
	if err != nil {
		t.Fatalf("generateSyso: %v", err)
	}

	rawSize := binary.LittleEndian.Uint32(b[36:40])
	rawPtr := binary.LittleEndian.Uint32(b[40:44])
	numRel := binary.LittleEndian.Uint16(b[52:54])
	if numRel != 2 {
		t.Fatalf("expected 2 relocations with -no-icon, got %d", numRel)
	}

	resources := walkRsrc(t, b[rawPtr:rawPtr+rawSize])
	if len(resources) != 2 {
		t.Fatalf("expected 2 resources (version + manifest), got %d", len(resources))
	}
	if resources[0].TypeID != rtVersion || resources[1].TypeID != rtManifest {
		t.Fatalf("unexpected resource types: %d, %d", resources[0].TypeID, resources[1].TypeID)
	}

	verifyVersionPayload(t, resources[0].Data, map[string]string{
		"CompanyName":      "Pavel Stsefanovich",
		"FileDescription":  "Simple Password Manager CLI",
		"FileVersion":      "2.0.0.0",
		"InternalName":     "spm",
		"LegalCopyright":   "MIT License",
		"OriginalFilename": "spm.exe",
		"ProductName":      "Simple Password Manager",
		"ProductVersion":   "2.0.0.0",
	})
}
