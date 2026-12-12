package contracts

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDisplayName bounds a display name, in bytes.
const MaxDisplayName = 96

// ValidDisplayName reports whether s can name an asset for people: 1 to
// MaxDisplayName bytes of letters, marks, digits, punctuation and symbols,
// with single spaces between words and none at either end. Control and
// formatting characters, such as bidirectional overrides or zero-width
// joiners, and other kinds of space are refused, so a name always reads as
// what it is. Identifiers stay tokens; only names may hold spaces.
func ValidDisplayName(s string) bool {
	if s == "" || len(s) > MaxDisplayName || !utf8.ValidString(s) || s[0] == ' ' || s[len(s)-1] == ' ' || strings.Contains(s, "  ") {
		return false
	}
	for _, r := range s {
		if r != ' ' && !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S) {
			return false
		}
	}
	return true
}
