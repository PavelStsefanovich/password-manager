package cli

import (
	"errors"
	"io"
)

func readWindowsPasswordLine(r io.Reader) ([]byte, error) {
	var buf [1]byte
	var ret []byte

	for {
		n, err := r.Read(buf[:])
		if n > 0 {
			switch buf[0] {
			case '\b', 0x7f:
				if len(ret) > 0 {
					ret[len(ret)-1] = 0
					ret = ret[:len(ret)-1]
				}
			case '\r':
				buf[0] = 0
				return ret, nil
			case '\n':
				// Windows console submits lines with '\r'; ignore any '\n'.
			default:
				ret = append(ret, buf[0])
			}
			buf[0] = 0
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(ret) > 0 {
				return ret, nil
			}
			clear(ret)
			return nil, err
		}
	}
}
