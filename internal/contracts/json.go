// Package contracts holds the versioned collector wire types and their
// strict decoding and canonical digest rules. It has no storage dependency.
package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxJSONDepth = 16

// ErrInvalid reports a request body that is not acceptable JSON for its
// contract. Messages never include request content.
var ErrInvalid = errors.New("invalid request")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// parseStrict parses one JSON value, rejecting duplicate object keys,
// invalid UTF-8, excessive nesting and trailing data. Numbers stay json.Number.
func parseStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, invalid("body is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("trailing data after JSON value")
	}
	return value, nil
}

//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, invalid("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, invalid("malformed JSON")
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			object := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, invalid("malformed JSON")
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, invalid("malformed JSON")
				}
				if _, dup := object[key]; dup {
					return nil, invalid("duplicate object key")
				}
				value, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			if _, err := dec.Token(); err != nil {
				return nil, invalid("malformed JSON")
			}
			return object, nil
		case '[':
			array := []any{}
			for dec.More() {
				value, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			if _, err := dec.Token(); err != nil {
				return nil, invalid("malformed JSON")
			}
			return array, nil
		}
		return nil, invalid("malformed JSON")
	default:
		return t, nil
	}
}

// canonicalize writes the RFC 8785 (JCS) form of a parsed value. The
// collector contract only carries integers, so non-integer numbers and
// integers beyond the IEEE 754 exact range are rejected rather than
// approximated.
//
//nolint:gocognit // one bounded pass over untrusted input; each case refuses or records in place.
func canonicalize(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		n, err := v.Int64()
		if err != nil || strings.ContainsAny(string(v), ".eE") || n > 1<<53 || n < -(1<<53) {
			return invalid("only exact integers are accepted")
		}
		fmt.Fprintf(buf, "%d", n)
	case string:
		writeCanonicalString(buf, v)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonicalize(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, key)
			buf.WriteByte(':')
			if err := canonicalize(buf, v[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return invalid("unsupported JSON value")
	}
	return nil
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hex[r>>4])
				buf.WriteByte(hex[r&0xf])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// Decoded is a strictly parsed request with its canonical digest.
type Decoded struct {
	Digest [32]byte
	tree   any
	raw    []byte
}

// Parse strictly parses a body and computes the SHA-256 of its RFC 8785
// canonical form, so semantically identical retries share a digest.
func Parse(data []byte) (Decoded, error) {
	tree, err := parseStrict(data)
	if err != nil {
		return Decoded{}, err
	}
	var buf bytes.Buffer
	if err := canonicalize(&buf, tree); err != nil {
		return Decoded{}, err
	}
	return Decoded{Digest: sha256.Sum256(buf.Bytes()), tree: tree, raw: data}, nil
}

// Into decodes the body into v, rejecting unknown fields.
func (d Decoded) Into(v any) error {
	dec := json.NewDecoder(bytes.NewReader(d.raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalid("body does not match the contract")
	}
	return nil
}

// requireKeys checks that an object carries every listed key, including
// keys whose contract value may be null.
func requireKeys(value any, keys ...string) error {
	object, ok := value.(map[string]any)
	if !ok {
		return invalid("expected a JSON object")
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return invalid("missing required field %s", key)
		}
	}
	return nil
}
