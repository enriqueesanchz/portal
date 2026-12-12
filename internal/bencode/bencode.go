// Package bencode implements the subset of bencoding used by the Mainline
// DHT: byte strings (as Go strings), integers, lists and dictionaries.
package bencode

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// Dict is a bencoded dictionary. Keys are encoded in sorted order.
type Dict = map[string]any

// List is a bencoded list.
type List = []any

const maxDepth = 32

var errSyntax = errors.New("bencode: syntax error")

// Encode appends the encoding of v to dst. Supported types are string,
// []byte, int, int64, List and Dict.
func Encode(dst []byte, v any) ([]byte, error) {
	switch v := v.(type) {
	case string:
		dst = strconv.AppendInt(dst, int64(len(v)), 10)
		return append(append(dst, ':'), v...), nil
	case []byte:
		return Encode(dst, string(v))
	case int:
		return Encode(dst, int64(v))
	case int64:
		dst = strconv.AppendInt(append(dst, 'i'), v, 10)
		return append(dst, 'e'), nil
	case List:
		dst = append(dst, 'l')
		for _, e := range v {
			var err error
			if dst, err = Encode(dst, e); err != nil {
				return nil, err
			}
		}
		return append(dst, 'e'), nil
	case Dict:
		dst = append(dst, 'd')
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			dst, _ = Encode(dst, k)
			var err error
			if dst, err = Encode(dst, v[k]); err != nil {
				return nil, err
			}
		}
		return append(dst, 'e'), nil
	}
	return nil, fmt.Errorf("bencode: unsupported type %T", v)
}

// Decode parses a single value that must span all of b.
func Decode(b []byte) (any, error) {
	v, n, err := decode(b, 0)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, errSyntax
	}
	return v, nil
}

func decode(b []byte, depth int) (any, int, error) {
	if len(b) == 0 || depth > maxDepth {
		return nil, 0, errSyntax
	}
	switch c := b[0]; {
	case c == 'i':
		end := bytes.IndexByte(b, 'e')
		if end < 2 {
			return nil, 0, errSyntax
		}
		n, err := strconv.ParseInt(string(b[1:end]), 10, 64)
		if err != nil {
			return nil, 0, errSyntax
		}
		return n, end + 1, nil
	case c >= '0' && c <= '9':
		colon := bytes.IndexByte(b, ':')
		if colon < 1 {
			return nil, 0, errSyntax
		}
		n, err := strconv.Atoi(string(b[:colon]))
		if err != nil || n < 0 || n > len(b)-colon-1 {
			return nil, 0, errSyntax
		}
		return string(b[colon+1 : colon+1+n]), colon + 1 + n, nil
	case c == 'l' || c == 'd':
		var list List
		dict := Dict{}
		pos := 1
		for {
			if pos >= len(b) {
				return nil, 0, errSyntax
			}
			if b[pos] == 'e' {
				pos++
				break
			}
			v, n, err := decode(b[pos:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			pos += n
			if c == 'l' {
				list = append(list, v)
				continue
			}
			key, ok := v.(string)
			if !ok {
				return nil, 0, errSyntax
			}
			if dict[key], n, err = decode(b[pos:], depth+1); err != nil {
				return nil, 0, err
			}
			pos += n
		}
		if c == 'l' {
			return list, pos, nil
		}
		return dict, pos, nil
	}
	return nil, 0, errSyntax
}
