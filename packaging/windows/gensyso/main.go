// Command gensyso generates a Windows COFF (.syso) object file containing
// embedded PE resources (ICON, MANIFEST, VERSIONINFO) from a .rc script using
// only the Go standard library.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      uint32 = 3
	rtGroupIcon uint32 = 14
	rtVersion   uint32 = 16
	rtManifest  uint32 = 24
	langENU     uint32 = 0x0409
)

type stringEntry struct {
	Key   string
	Value string
}

type rcSpec struct {
	IconPath       string
	ManifestPath   string
	FileVersion    [4]uint16
	ProductVersion [4]uint16
	FileFlagsMask  uint32
	FileFlags      uint32
	FileOS         uint32
	FileType       uint32
	FileSubtype    uint32
	Strings        []stringEntry
	LangID         uint16
	CharsetID      uint16
}

type iconEntry struct {
	Width      uint8
	Height     uint8
	ColorCount uint8
	Reserved   uint8
	Planes     uint16
	BitCount   uint16
	Data       []byte
}

type resourceItem struct {
	TypeID uint32
	ResID  uint32
	LangID uint32
	Data   []byte
}

var (
	reIcon         = regexp.MustCompile(`^\s*1\s+ICON\s+"([^"]+)"\s*$`)
	reManifest     = regexp.MustCompile(`^\s*1\s+24\s+"([^"]+)"\s*$`)
	reFileVer      = regexp.MustCompile(`^\s*FILEVERSION\s+(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*$`)
	reProdVer      = regexp.MustCompile(`^\s*PRODUCTVERSION\s+(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*$`)
	reFlagVal      = regexp.MustCompile(`^\s*(FILEFLAGSMASK|FILEFLAGS|FILEOS|FILETYPE|FILESUBTYPE)\s+(0x[0-9a-fA-F]+|\d+)L?\s*$`)
	reStringValue  = regexp.MustCompile(`^\s*VALUE\s+"([^"]+)"\s*,\s*"([^"]*)"\s*$`)
	reTranslation  = regexp.MustCompile(`^\s*VALUE\s+"Translation"\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*$`)
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "gensyso: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("gensyso", flag.ContinueOnError)
	rcPath := fs.String("rc", "packaging/windows/app.rc", "path to Windows .rc file")
	arch := fs.String("arch", "amd64", "target Windows architecture (amd64, arm64, 386)")
	outPath := fs.String("out", "", "output .syso file path")
	desc := fs.String("description", "", "override FileDescription")
	internalName := fs.String("internal-name", "", "override InternalName")
	originalFilename := fs.String("original-filename", "", "override OriginalFilename")
	noIcon := fs.Bool("no-icon", false, "omit RT_ICON and RT_GROUP_ICON resources")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("-out is required")
	}

	sysoBytes, err := generateSyso(*rcPath, *arch, *desc, *internalName, *originalFilename, *noIcon)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(*outPath, sysoBytes, 0o644)
}

func generateSyso(rcPath, arch, descOverride, internalOverride, origOverride string, noIcon bool) ([]byte, error) {
	rawRC, err := os.ReadFile(rcPath)
	if err != nil {
		return nil, fmt.Errorf("read rc %q: %w", rcPath, err)
	}
	spec, err := parseRC(string(rawRC), filepath.Dir(rcPath))
	if err != nil {
		return nil, fmt.Errorf("parse rc %q: %w", rcPath, err)
	}

	if descOverride != "" {
		setStringEntry(&spec.Strings, "FileDescription", descOverride)
	}
	if internalOverride != "" {
		setStringEntry(&spec.Strings, "InternalName", internalOverride)
	}
	if origOverride != "" {
		setStringEntry(&spec.Strings, "OriginalFilename", origOverride)
	}

	var items []resourceItem

	if !noIcon && spec.IconPath != "" {
		rawICO, err := os.ReadFile(spec.IconPath)
		if err != nil {
			return nil, fmt.Errorf("read icon %q: %w", spec.IconPath, err)
		}
		icons, err := parseICO(rawICO)
		if err != nil {
			return nil, fmt.Errorf("parse icon %q: %w", spec.IconPath, err)
		}
		for i, ic := range icons {
			items = append(items, resourceItem{
				TypeID: rtIcon,
				ResID:  uint32(i + 1),
				LangID: langENU,
				Data:   ic.Data,
			})
		}
		items = append(items, resourceItem{
			TypeID: rtGroupIcon,
			ResID:  1,
			LangID: langENU,
			Data:   buildGroupIcon(icons),
		})
	}

	items = append(items, resourceItem{
		TypeID: rtVersion,
		ResID:  1,
		LangID: langENU,
		Data:   buildVersionInfo(spec),
	})

	if spec.ManifestPath != "" {
		manifestBytes, err := os.ReadFile(spec.ManifestPath)
		if err != nil {
			return nil, fmt.Errorf("read manifest %q: %w", spec.ManifestPath, err)
		}
		items = append(items, resourceItem{
			TypeID: rtManifest,
			ResID:  1,
			LangID: langENU,
			Data:   manifestBytes,
		})
	}

	return buildCOFF(arch, items)
}

func setStringEntry(entries *[]stringEntry, key, val string) {
	for i := range *entries {
		if (*entries)[i].Key == key {
			(*entries)[i].Value = val
			return
		}
	}
	*entries = append(*entries, stringEntry{Key: key, Value: val})
}

func parseVersionTuple(m []string) ([4]uint16, error) {
	var v [4]uint16
	for i := 0; i < 4; i++ {
		n, err := strconv.ParseUint(m[i+1], 10, 16)
		if err != nil {
			return v, err
		}
		v[i] = uint16(n)
	}
	return v, nil
}

func parseUInt32Literal(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(n), nil
}

func parseRC(content, baseDir string) (rcSpec, error) {
	spec := rcSpec{
		FileFlagsMask: 0x3f,
		FileOS:        0x00040004,
		FileType:      0x1,
		LangID:        0x0409,
		CharsetID:     0x04b0,
	}

	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		switch {
		case reIcon.MatchString(line):
			m := reIcon.FindStringSubmatch(line)
			spec.IconPath = filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(m[1])))
		case reManifest.MatchString(line):
			m := reManifest.FindStringSubmatch(line)
			spec.ManifestPath = filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(m[1])))
		case reFileVer.MatchString(line):
			v, err := parseVersionTuple(reFileVer.FindStringSubmatch(line))
			if err != nil {
				return spec, fmt.Errorf("invalid FILEVERSION: %w", err)
			}
			spec.FileVersion = v
		case reProdVer.MatchString(line):
			v, err := parseVersionTuple(reProdVer.FindStringSubmatch(line))
			if err != nil {
				return spec, fmt.Errorf("invalid PRODUCTVERSION: %w", err)
			}
			spec.ProductVersion = v
		case reFlagVal.MatchString(line):
			m := reFlagVal.FindStringSubmatch(line)
			val, err := parseUInt32Literal(m[2])
			if err != nil {
				return spec, fmt.Errorf("invalid %s: %w", m[1], err)
			}
			switch m[1] {
			case "FILEFLAGSMASK":
				spec.FileFlagsMask = val
			case "FILEFLAGS":
				spec.FileFlags = val
			case "FILEOS":
				spec.FileOS = val
			case "FILETYPE":
				spec.FileType = val
			case "FILESUBTYPE":
				spec.FileSubtype = val
			}
		case reStringValue.MatchString(line):
			m := reStringValue.FindStringSubmatch(line)
			setStringEntry(&spec.Strings, m[1], m[2])
		case reTranslation.MatchString(line):
			m := reTranslation.FindStringSubmatch(line)
			lang, err := parseUInt32Literal(m[1])
			if err != nil {
				return spec, fmt.Errorf("invalid Translation lang: %w", err)
			}
			charset, err := parseUInt32Literal(m[2])
			if err != nil {
				return spec, fmt.Errorf("invalid Translation charset: %w", err)
			}
			spec.LangID = uint16(lang)
			spec.CharsetID = uint16(charset)
		}
	}

	if len(spec.Strings) == 0 {
		return spec, errors.New("no StringFileInfo VALUE entries found in .rc")
	}
	return spec, nil
}

func parseICO(data []byte) ([]iconEntry, error) {
	if len(data) < 6 {
		return nil, errors.New("truncated ICO header")
	}
	reserved := binary.LittleEndian.Uint16(data[0:2])
	typ := binary.LittleEndian.Uint16(data[2:4])
	count := binary.LittleEndian.Uint16(data[4:6])
	if reserved != 0 || typ != 1 || count == 0 {
		return nil, fmt.Errorf("invalid ICO header (reserved=%d type=%d count=%d)", reserved, typ, count)
	}

	dirEnd := 6 + int(count)*16
	if len(data) < dirEnd {
		return nil, errors.New("truncated ICO directory entries")
	}

	entries := make([]iconEntry, 0, count)
	for i := 0; i < int(count); i++ {
		off := 6 + i*16
		bytesInRes := binary.LittleEndian.Uint32(data[off+8 : off+12])
		imgOffset := binary.LittleEndian.Uint32(data[off+12 : off+16])
		end := uint64(imgOffset) + uint64(bytesInRes)
		if bytesInRes == 0 || end > uint64(len(data)) {
			return nil, fmt.Errorf("ICO entry %d out of bounds (offset=%d size=%d len=%d)", i, imgOffset, bytesInRes, len(data))
		}
		img := make([]byte, bytesInRes)
		copy(img, data[imgOffset:end])
		entries = append(entries, iconEntry{
			Width:      data[off+0],
			Height:     data[off+1],
			ColorCount: data[off+2],
			Reserved:   data[off+3],
			Planes:     binary.LittleEndian.Uint16(data[off+4 : off+6]),
			BitCount:   binary.LittleEndian.Uint16(data[off+6 : off+8]),
			Data:       img,
		})
	}
	return entries, nil
}

func buildGroupIcon(entries []iconEntry) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // idReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // idType = 1 (ICON)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(entries)))
	for i, e := range entries {
		buf.WriteByte(e.Width)
		buf.WriteByte(e.Height)
		buf.WriteByte(e.ColorCount)
		buf.WriteByte(e.Reserved)
		_ = binary.Write(&buf, binary.LittleEndian, e.Planes)
		_ = binary.Write(&buf, binary.LittleEndian, e.BitCount)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(e.Data)))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))
	}
	return buf.Bytes()
}

func encodeUTF16Z(s string) []byte {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, (len(units)+1)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return buf
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildVersionBlock(key string, wType uint16, wValueLen uint16, value []byte, children [][]byte) []byte {
	var buf bytes.Buffer
	// Reserve header (wLength, wValueLength, wType)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, wValueLen)
	_ = binary.Write(&buf, binary.LittleEndian, wType)
	buf.Write(encodeUTF16Z(key))
	pad4(&buf)
	if len(value) > 0 {
		buf.Write(value)
	}
	for _, child := range children {
		pad4(&buf)
		buf.Write(child)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func buildVersionInfo(spec rcSpec) []byte {
	var fixed bytes.Buffer
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0xFEEF04BD)) // dwSignature
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0x00010000)) // dwStrucVersion
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(spec.FileVersion[0])<<16)|uint32(spec.FileVersion[1]))
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(spec.FileVersion[2])<<16)|uint32(spec.FileVersion[3]))
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(spec.ProductVersion[0])<<16)|uint32(spec.ProductVersion[1]))
	_ = binary.Write(&fixed, binary.LittleEndian, (uint32(spec.ProductVersion[2])<<16)|uint32(spec.ProductVersion[3]))
	_ = binary.Write(&fixed, binary.LittleEndian, spec.FileFlagsMask)
	_ = binary.Write(&fixed, binary.LittleEndian, spec.FileFlags)
	_ = binary.Write(&fixed, binary.LittleEndian, spec.FileOS)
	_ = binary.Write(&fixed, binary.LittleEndian, spec.FileType)
	_ = binary.Write(&fixed, binary.LittleEndian, spec.FileSubtype)
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0)) // dwFileDateMS
	_ = binary.Write(&fixed, binary.LittleEndian, uint32(0)) // dwFileDateLS

	var stringBlocks [][]byte
	for _, s := range spec.Strings {
		valBytes := encodeUTF16Z(s.Value)
		valWords := uint16(len(valBytes) / 2)
		stringBlocks = append(stringBlocks, buildVersionBlock(s.Key, 1, valWords, valBytes, nil))
	}

	tableName := fmt.Sprintf("%04x%04x", spec.LangID, spec.CharsetID)
	stringTable := buildVersionBlock(tableName, 1, 0, nil, stringBlocks)
	stringFileInfo := buildVersionBlock("StringFileInfo", 1, 0, nil, [][]byte{stringTable})

	var trans bytes.Buffer
	_ = binary.Write(&trans, binary.LittleEndian, spec.LangID)
	_ = binary.Write(&trans, binary.LittleEndian, spec.CharsetID)
	varBlock := buildVersionBlock("Translation", 1, uint16(trans.Len()), trans.Bytes(), nil)
	// Per Microsoft Var structure spec, wType is 0 for binary data.
	binary.LittleEndian.PutUint16(varBlock[4:6], 0)
	varFileInfo := buildVersionBlock("VarFileInfo", 1, 0, nil, [][]byte{varBlock})

	return buildVersionBlock("VS_VERSION_INFO", 0, uint16(fixed.Len()), fixed.Bytes(), [][]byte{
		stringFileInfo,
		varFileInfo,
	})
}

type coffReloc struct {
	VirtualAddress   uint32
	SymbolTableIndex uint32
	Type             uint16
}

func coffArchParams(arch string) (machine uint16, relocType uint16, err error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64":
		return 0x8664, 0x0003, nil // IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB
	case "arm64":
		return 0xAA64, 0x0002, nil // IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB
	case "386":
		return 0x014c, 0x0007, nil // IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB
	default:
		return 0, 0, fmt.Errorf("unsupported Windows arch %q (expected amd64, arm64, or 386)", arch)
	}
}

func buildCOFF(arch string, items []resourceItem) ([]byte, error) {
	machine, relocType, err := coffArchParams(arch)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errors.New("no resources to write")
	}

	sorted := append([]resourceItem(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].TypeID != sorted[j].TypeID {
			return sorted[i].TypeID < sorted[j].TypeID
		}
		if sorted[i].ResID != sorted[j].ResID {
			return sorted[i].ResID < sorted[j].ResID
		}
		return sorted[i].LangID < sorted[j].LangID
	})

	type langGroup struct {
		item resourceItem
	}
	type idGroup struct {
		resID uint32
		langs []langGroup
	}
	type typeGroup struct {
		typeID uint32
		ids    []idGroup
	}

	var tree []typeGroup
	for _, it := range sorted {
		if len(tree) == 0 || tree[len(tree)-1].typeID != it.TypeID {
			tree = append(tree, typeGroup{typeID: it.TypeID})
		}
		tg := &tree[len(tree)-1]
		if len(tg.ids) == 0 || tg.ids[len(tg.ids)-1].resID != it.ResID {
			tg.ids = append(tg.ids, idGroup{resID: it.ResID})
		}
		ig := &tg.ids[len(tg.ids)-1]
		ig.langs = append(ig.langs, langGroup{item: it})
	}

	// Calculate exact byte offsets within .rsrc:
	// [Root dir] [Type dirs...] [ID/Lang dirs...] [Data entries...] [Raw payloads (4-byte aligned)]
	const dirHdrSize = 16
	const dirEntSize = 8
	const dataEntSize = 16

	offset := dirHdrSize + len(tree)*dirEntSize
	typeDirOffsets := make([]uint32, len(tree))
	for ti, tg := range tree {
		typeDirOffsets[ti] = uint32(offset)
		offset += dirHdrSize + len(tg.ids)*dirEntSize
	}

	idDirOffsets := make([][]uint32, len(tree))
	for ti, tg := range tree {
		idDirOffsets[ti] = make([]uint32, len(tg.ids))
		for ii, ig := range tg.ids {
			idDirOffsets[ti][ii] = uint32(offset)
			offset += dirHdrSize + len(ig.langs)*dirEntSize
		}
	}

	dataEntryOffsets := make([]uint32, len(sorted))
	for idx := range sorted {
		dataEntryOffsets[idx] = uint32(offset)
		offset += dataEntSize
	}

	// Align payload start to 4 bytes
	for offset%4 != 0 {
		offset++
	}
	payloadOffsets := make([]uint32, len(sorted))
	for idx, it := range sorted {
		payloadOffsets[idx] = uint32(offset)
		offset += len(it.Data)
		for offset%4 != 0 {
			offset++
		}
	}

	var rsrc bytes.Buffer
	writeDirHeader := func(numID uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		_ = binary.Write(&rsrc, binary.LittleEndian, numID)     // NumberOfIdEntries
	}
	writeDirEntry := func(id uint32, off uint32, isDir bool) {
		if isDir {
			off |= 0x80000000
		}
		_ = binary.Write(&rsrc, binary.LittleEndian, id)
		_ = binary.Write(&rsrc, binary.LittleEndian, off)
	}

	// Level 1: Root directory
	writeDirHeader(uint16(len(tree)))
	for ti, tg := range tree {
		writeDirEntry(tg.typeID, typeDirOffsets[ti], true)
	}

	// Level 2: Type directories
	for ti, tg := range tree {
		writeDirHeader(uint16(len(tg.ids)))
		for ii, ig := range tg.ids {
			writeDirEntry(ig.resID, idDirOffsets[ti][ii], true)
		}
	}

	// Level 3: ID directories
	leafIdx := 0
	for _, tg := range tree {
		for _, ig := range tg.ids {
			writeDirHeader(uint16(len(ig.langs)))
			for _, lg := range ig.langs {
				writeDirEntry(lg.item.LangID, dataEntryOffsets[leafIdx], false)
				leafIdx++
			}
		}
	}

	// Data entries + relocations
	relocs := make([]coffReloc, len(sorted))
	for idx, it := range sorted {
		relocs[idx] = coffReloc{
			VirtualAddress:   dataEntryOffsets[idx],
			SymbolTableIndex: 0,
			Type:             relocType,
		}
		_ = binary.Write(&rsrc, binary.LittleEndian, payloadOffsets[idx])
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(it.Data)))
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // CodePage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Reserved
	}

	// Raw resource payloads
	for _, it := range sorted {
		pad4(&rsrc)
		rsrc.Write(it.Data)
	}
	pad4(&rsrc)

	rsrcBytes := rsrc.Bytes()
	const fileHdrSize = 20
	const secHdrSize = 40
	const rawPtr = fileHdrSize + secHdrSize
	relocPtr := uint32(rawPtr + len(rsrcBytes))
	symPtr := relocPtr + uint32(len(relocs)*10)

	var coff bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&coff, binary.LittleEndian, machine)
	_ = binary.Write(&coff, binary.LittleEndian, uint16(1)) // NumberOfSections
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // TimeDateStamp
	_ = binary.Write(&coff, binary.LittleEndian, symPtr)    // PointerToSymbolTable
	_ = binary.Write(&coff, binary.LittleEndian, uint32(1)) // NumberOfSymbols
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // SizeOfOptionalHeader
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // Characteristics

	// IMAGE_SECTION_HEADER ".rsrc" (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualSize
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // VirtualAddress
	_ = binary.Write(&coff, binary.LittleEndian, uint32(len(rsrcBytes))) // SizeOfRawData
	_ = binary.Write(&coff, binary.LittleEndian, uint32(rawPtr))         // PointerToRawData
	_ = binary.Write(&coff, binary.LittleEndian, relocPtr)               // PointerToRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0))              // PointerToLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint16(len(relocs)))    // NumberOfRelocations
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0))              // NumberOfLinenumbers
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0x40000040))     // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Section data
	coff.Write(rsrcBytes)

	// Relocations
	for _, rel := range relocs {
		_ = binary.Write(&coff, binary.LittleEndian, rel.VirtualAddress)
		_ = binary.Write(&coff, binary.LittleEndian, rel.SymbolTableIndex)
		_ = binary.Write(&coff, binary.LittleEndian, rel.Type)
	}

	// Symbol table: 1 static section symbol for ".rsrc" (18 bytes)
	coff.Write(secName[:])
	_ = binary.Write(&coff, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&coff, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&coff, binary.LittleEndian, uint16(0)) // Type
	coff.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	coff.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (4-byte length = 4, empty)
	_ = binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes(), nil
}
