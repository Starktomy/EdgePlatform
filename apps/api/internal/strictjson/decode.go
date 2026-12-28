// Package strictjson decodes the lowercase JSON objects shared by API
// request bodies and operator configuration. Callers enforce a size limit.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var invalid = errors.New("invalid JSON, duplicate or unknown fields")

// Object keys are unique and lowercase at every level.
func uniqueFields(d *json.Decoder, depth int) error {
	if depth > 16 {
		return invalid
	}
	token, err := d.Token()
	if err != nil {
		return invalid
	}
	switch token {
	case json.Delim('{'):
		keys := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			str, ok := k.(string)
			if err != nil || !ok || keys[str] || strings.ToLower(str) != str {
				return invalid
			}
			keys[str] = true
			if err := uniqueFields(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case json.Delim('['):
		for d.More() {
			if err := uniqueFields(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case nil:
		return invalid
	}
	return err
}

// Decode rejects malformed UTF-8, nulls, unknown fields and extra input.
func Decode(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return invalid
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	check.UseNumber()
	if uniqueFields(check, 0) != nil {
		return invalid
	}
	if _, err := check.Token(); err != io.EOF {
		return invalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil {
		return invalid
	}
	return nil
}
