package legacy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

var errCorruptSQLite = errors.New("invalid or unsupported SQLite3 database file")

type sqliteValue struct {
	isNull bool
	intVal int64
	strVal string
	rawVal []byte
}

func (v sqliteValue) asString() string {
	if v.isNull {
		return ""
	}
	if v.strVal != "" {
		return v.strVal
	}
	if len(v.rawVal) > 0 {
		return string(v.rawVal)
	}
	return ""
}

func (v sqliteValue) asBytes() []byte {
	if v.isNull {
		return nil
	}
	if len(v.rawVal) > 0 {
		return v.rawVal
	}
	if v.strVal != "" {
		return []byte(v.strVal)
	}
	return nil
}

type sqliteRow struct {
	rowID  int64
	values []sqliteValue
}

type sqliteDB struct {
	data       []byte
	pageSize   int
	usableSize int
	pageCount  int
}

func openSQLiteBytes(data []byte) (*sqliteDB, error) {
	if len(data) < 100 {
		return nil, fmt.Errorf("%w: file smaller than 100-byte header", errCorruptSQLite)
	}
	if !bytes.Equal(data[:16], []byte("SQLite format 3\x00")) {
		return nil, fmt.Errorf("%w: missing SQLite format 3 header", errCorruptSQLite)
	}
	rawPageSize := int(binary.BigEndian.Uint16(data[16:18]))
	if rawPageSize == 1 {
		rawPageSize = 65536
	}
	if rawPageSize < 512 || (rawPageSize&(rawPageSize-1)) != 0 {
		return nil, fmt.Errorf("%w: invalid page size %d", errCorruptSQLite, rawPageSize)
	}
	reserved := int(data[20])
	usable := rawPageSize - reserved
	if usable < 480 {
		return nil, fmt.Errorf("%w: invalid usable page size %d", errCorruptSQLite, usable)
	}
	if len(data)%rawPageSize != 0 {
		return nil, fmt.Errorf("%w: file size is not a multiple of page size", errCorruptSQLite)
	}
	// Check text encoding at offset 56 (1 = UTF-8).
	encoding := binary.BigEndian.Uint32(data[56:60])
	if encoding != 0 && encoding != 1 {
		return nil, fmt.Errorf("%w: unsupported SQLite text encoding %d (expected UTF-8)", errCorruptSQLite, encoding)
	}
	return &sqliteDB{
		data:       data,
		pageSize:   rawPageSize,
		usableSize: usable,
		pageCount:  len(data) / rawPageSize,
	}, nil
}

func (db *sqliteDB) getPage(pageNum int) ([]byte, error) {
	if pageNum < 1 || pageNum > db.pageCount {
		return nil, fmt.Errorf("%w: page %d out of bounds (1..%d)", errCorruptSQLite, pageNum, db.pageCount)
	}
	start := (pageNum - 1) * db.pageSize
	return db.data[start : start+db.usableSize], nil
}

func (db *sqliteDB) findTableRoots() (map[string]int, error) {
	rows, err := db.scanTableBTree(1, map[int]bool{})
	if err != nil {
		return nil, err
	}
	roots := make(map[string]int)
	for _, r := range rows {
		// sqlite_schema columns: (type, name, tbl_name, rootpage, sql)
		if len(r.values) < 4 {
			continue
		}
		if r.values[0].asString() != "table" {
			continue
		}
		name := r.values[1].asString()
		rootPage := int(r.values[3].intVal)
		if name != "" && rootPage >= 1 {
			roots[name] = rootPage
		}
	}
	return roots, nil
}

func (db *sqliteDB) scanTableBTree(pageNum int, visited map[int]bool) ([]sqliteRow, error) {
	if visited[pageNum] {
		return nil, fmt.Errorf("%w: cycle detected at page %d", errCorruptSQLite, pageNum)
	}
	visited[pageNum] = true

	page, err := db.getPage(pageNum)
	if err != nil {
		return nil, err
	}
	hdrOff := 0
	if pageNum == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(page) {
		return nil, errCorruptSQLite
	}

	pageType := page[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))

	switch pageType {
	case 0x0d: // Table B-tree leaf page
		ptrStart := hdrOff + 8
		if ptrStart+cellCount*2 > len(page) {
			return nil, errCorruptSQLite
		}
		rows := make([]sqliteRow, 0, cellCount)
		for i := 0; i < cellCount; i++ {
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			row, err := db.readLeafCell(page, cellOff)
			if err != nil {
				return nil, err
			}
			rows = append(rows, row)
		}
		return rows, nil

	case 0x05: // Table B-tree interior page
		if hdrOff+12 > len(page) {
			return nil, errCorruptSQLite
		}
		rightMost := int(binary.BigEndian.Uint32(page[hdrOff+8 : hdrOff+12]))
		ptrStart := hdrOff + 12
		if ptrStart+cellCount*2 > len(page) {
			return nil, errCorruptSQLite
		}
		var all []sqliteRow
		for i := 0; i < cellCount; i++ {
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if cellOff+4 > len(page) {
				return nil, errCorruptSQLite
			}
			leftChild := int(binary.BigEndian.Uint32(page[cellOff : cellOff+4]))
			sub, err := db.scanTableBTree(leftChild, visited)
			if err != nil {
				return nil, err
			}
			all = append(all, sub...)
		}
		sub, err := db.scanTableBTree(rightMost, visited)
		if err != nil {
			return nil, err
		}
		all = append(all, sub...)
		return all, nil

	default:
		return nil, fmt.Errorf("%w: unexpected B-tree page type 0x%02x", errCorruptSQLite, pageType)
	}
}

func (db *sqliteDB) readLeafCell(page []byte, cellOff int) (sqliteRow, error) {
	if cellOff >= len(page) {
		return sqliteRow{}, errCorruptSQLite
	}
	payloadSizeU64, n1, err := readSQLiteVarint(page[cellOff:])
	if err != nil {
		return sqliteRow{}, err
	}
	rowIDU64, n2, err := readSQLiteVarint(page[cellOff+n1:])
	if err != nil {
		return sqliteRow{}, err
	}
	if payloadSizeU64 > 64*1024*1024 {
		return sqliteRow{}, fmt.Errorf("%w: cell payload too large", errCorruptSQLite)
	}
	payloadSize := int(payloadSizeU64)
	pos := cellOff + n1 + n2

	// SQLite table leaf local payload calculation:
	u := db.usableSize
	x := u - 35
	var payload []byte
	if payloadSize <= x {
		if pos+payloadSize > len(page) {
			return sqliteRow{}, errCorruptSQLite
		}
		payload = page[pos : pos+payloadSize]
	} else {
		m := ((u - 12) * 32 / 255) - 23
		k := m + ((payloadSize - m) % (u - 4))
		localLen := k
		if k > x {
			localLen = m
		}
		if pos+localLen+4 > len(page) {
			return sqliteRow{}, errCorruptSQLite
		}
		payload = make([]byte, 0, payloadSize)
		payload = append(payload, page[pos:pos+localLen]...)
		overflowPage := int(binary.BigEndian.Uint32(page[pos+localLen : pos+localLen+4]))
		seenOverflow := map[int]bool{}
		for len(payload) < payloadSize && overflowPage != 0 {
			if seenOverflow[overflowPage] {
				return sqliteRow{}, fmt.Errorf("%w: overflow cycle", errCorruptSQLite)
			}
			seenOverflow[overflowPage] = true
			ovPage, err := db.getPage(overflowPage)
			if err != nil {
				return sqliteRow{}, err
			}
			nextOv := int(binary.BigEndian.Uint32(ovPage[0:4]))
			rem := payloadSize - len(payload)
			chunk := ovPage[4:]
			if rem < len(chunk) {
				chunk = chunk[:rem]
			}
			payload = append(payload, chunk...)
			overflowPage = nextOv
		}
		if len(payload) != payloadSize {
			return sqliteRow{}, fmt.Errorf("%w: incomplete overflow chain", errCorruptSQLite)
		}
	}

	vals, err := parseSQLiteRecord(payload)
	if err != nil {
		return sqliteRow{}, err
	}
	return sqliteRow{
		rowID:  int64(rowIDU64),
		values: vals,
	}, nil
}

func parseSQLiteRecord(rec []byte) ([]sqliteValue, error) {
	hdrSizeU64, n, err := readSQLiteVarint(rec)
	if err != nil {
		return nil, err
	}
	hdrSize := int(hdrSizeU64)
	if hdrSize < n || hdrSize > len(rec) {
		return nil, errCorruptSQLite
	}

	var serialTypes []uint64
	hdrPos := n
	for hdrPos < hdrSize {
		st, sn, err := readSQLiteVarint(rec[hdrPos:hdrSize])
		if err != nil {
			return nil, err
		}
		serialTypes = append(serialTypes, st)
		hdrPos += sn
	}

	bodyPos := hdrSize
	values := make([]sqliteValue, len(serialTypes))
	for i, st := range serialTypes {
		switch {
		case st == 0:
			values[i] = sqliteValue{isNull: true}
		case st >= 1 && st <= 6:
			byteLen := [7]int{0, 1, 2, 3, 4, 6, 8}[st]
			if bodyPos+byteLen > len(rec) {
				return nil, errCorruptSQLite
			}
			values[i] = sqliteValue{intVal: readSignedBE(rec[bodyPos : bodyPos+byteLen])}
			bodyPos += byteLen
		case st == 7:
			if bodyPos+8 > len(rec) {
				return nil, errCorruptSQLite
			}
			bits := binary.BigEndian.Uint64(rec[bodyPos : bodyPos+8])
			_ = math.Float64frombits(bits)
			bodyPos += 8
		case st == 8:
			values[i] = sqliteValue{intVal: 0}
		case st == 9:
			values[i] = sqliteValue{intVal: 1}
		case st >= 12 && st%2 == 0:
			blobLen := int((st - 12) / 2)
			if bodyPos+blobLen > len(rec) {
				return nil, errCorruptSQLite
			}
			cp := make([]byte, blobLen)
			copy(cp, rec[bodyPos:bodyPos+blobLen])
			values[i] = sqliteValue{rawVal: cp}
			bodyPos += blobLen
		case st >= 13 && st%2 == 1:
			strLen := int((st - 13) / 2)
			if bodyPos+strLen > len(rec) {
				return nil, errCorruptSQLite
			}
			values[i] = sqliteValue{strVal: string(rec[bodyPos : bodyPos+strLen])}
			bodyPos += strLen
		default:
			return nil, fmt.Errorf("%w: reserved serial type %d", errCorruptSQLite, st)
		}
	}
	return values, nil
}

func readSignedBE(b []byte) int64 {
	var u uint64
	for _, c := range b {
		u = (u << 8) | uint64(c)
	}
	bits := uint(len(b) * 8)
	if bits < 64 && (b[0]&0x80) != 0 {
		u |= ^uint64(0) << bits
	}
	return int64(u)
}

func readSQLiteVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errCorruptSQLite
	}
	var v uint64
	for i := 0; i < 8 && i < len(b); i++ {
		v = (v << 7) | uint64(b[i]&0x7f)
		if (b[i] & 0x80) == 0 {
			return v, i + 1, nil
		}
	}
	if len(b) >= 9 {
		v = (v << 8) | uint64(b[8])
		return v, 9, nil
	}
	return 0, 0, errCorruptSQLite
}
