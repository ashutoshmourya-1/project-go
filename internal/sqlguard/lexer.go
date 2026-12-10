package sqlguard

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// tokenKind batata hai ki token kis type ka hai.
type tokenKind int

const (
	tkWord        tokenKind = iota // unquoted identifier / keyword (lowercased)
	tkQuotedIdent                  // "Quoted Identifier" (case preserved)
	tkString                       // '...', E'...', $tag$...$tag$
	tkNumber
	tkParam // $1
	tkPunct // ; ( ) , . and operators
)

type token struct {
	kind tokenKind
	val  string
	pos  int
}

// lex is a small PostgreSQL tokenizer.
//
// Iska kaam full parsing nahi hai: bas itna samajhna hai ki kaunsa text
// comment hai, kaunsa string literal hai, aur kaunsa asli keyword hai.
// Isse `/* DROP */`, `'; DELETE ...'` ya `$$...$$` jaise tricks se guard
// confuse nahi hota. Comments drop kar diye jaate hain.
//
// Kuch bhi unterminated mila (string, comment, quoted ident) to error:
// fail closed.
func lex(sql string) ([]token, error) {
	var toks []token
	i := 0
	n := len(sql)

	for i < n {
		c := sql[i]

		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++

		// -- line comment
		case c == '-' && i+1 < n && sql[i+1] == '-':
			for i < n && sql[i] != '\n' {
				i++
			}

		// /* block comment */ (Postgres me nested ho sakte hain)
		case c == '/' && i+1 < n && sql[i+1] == '*':
			start := i
			depth := 0
			for i < n {
				if i+1 < n && sql[i] == '/' && sql[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if i+1 < n && sql[i] == '*' && sql[i+1] == '/' {
					depth--
					i += 2
					if depth == 0 {
						break
					}
					continue
				}
				i++
			}
			if depth != 0 {
				return nil, fmt.Errorf("unterminated block comment at %d", start)
			}

		// 'string literal'
		case c == '\'':
			end, err := scanQuoted(sql, i, '\'', false)
			if err != nil {
				return nil, err
			}
			toks = append(toks, token{tkString, sql[i:end], i})
			i = end

		// "quoted identifier"
		case c == '"':
			end, err := scanQuoted(sql, i, '"', false)
			if err != nil {
				return nil, err
			}
			inner := strings.ReplaceAll(sql[i+1:end-1], `""`, `"`)
			toks = append(toks, token{tkQuotedIdent, inner, i})
			i = end

		// $1 param or $tag$ dollar-quoted string
		case c == '$':
			if i+1 < n && sql[i+1] >= '0' && sql[i+1] <= '9' {
				j := i + 1
				for j < n && sql[j] >= '0' && sql[j] <= '9' {
					j++
				}
				toks = append(toks, token{tkParam, sql[i:j], i})
				i = j
				continue
			}
			j := i + 1
			for j < n && isIdentPart(sql[j]) && sql[j] != '$' {
				j++
			}
			if j >= n || sql[j] != '$' {
				return nil, fmt.Errorf("unexpected '$' at %d", i)
			}
			tag := sql[i : j+1] // e.g. $$ or $body$
			closeIdx := strings.Index(sql[j+1:], tag)
			if closeIdx < 0 {
				return nil, fmt.Errorf("unterminated dollar-quoted string at %d", i)
			}
			end := j + 1 + closeIdx + len(tag)
			toks = append(toks, token{tkString, sql[i:end], i})
			i = end

		case c >= '0' && c <= '9' || (c == '.' && i+1 < n && sql[i+1] >= '0' && sql[i+1] <= '9'):
			j := i
			for j < n && (isIdentPart(sql[j]) || sql[j] == '.') {
				j++
			}
			toks = append(toks, token{tkNumber, sql[i:j], i})
			i = j

		case isIdentStart(sql, i):
			j := i
			for j < n && isIdentPartAt(sql, j) {
				_, size := utf8.DecodeRuneInString(sql[j:])
				j += size
			}
			word := strings.ToLower(sql[i:j])

			// String prefixes: E'..' (backslash escapes), B'..', X'..', U&'..'
			if j < n && sql[j] == '\'' && (word == "e" || word == "b" || word == "x" || word == "n") {
				end, err := scanQuoted(sql, j, '\'', word == "e")
				if err != nil {
					return nil, err
				}
				toks = append(toks, token{tkString, sql[i:end], i})
				i = end
				continue
			}
			if word == "u" && j+1 < n && sql[j] == '&' && (sql[j+1] == '\'' || sql[j+1] == '"') {
				end, err := scanQuoted(sql, j+1, sql[j+1], false)
				if err != nil {
					return nil, err
				}
				kind := tkString
				if sql[j+1] == '"' {
					kind = tkQuotedIdent
				}
				toks = append(toks, token{kind, strings.ToLower(sql[i:end]), i})
				i = end
				continue
			}
			toks = append(toks, token{tkWord, word, i})
			i = j

		default:
			// Punctuation / operators: one char at a time is enough for our checks.
			_, size := utf8.DecodeRuneInString(sql[i:])
			toks = append(toks, token{tkPunct, sql[i : i+size], i})
			i += size
		}
	}
	return toks, nil
}

// scanQuoted returns the index just past the closing quote.
// Doubled quote (” or "") is an escape. backslash=true ho to \' bhi escape hai (E-strings).
func scanQuoted(s string, start int, q byte, backslash bool) (int, error) {
	i := start + 1
	for i < len(s) {
		switch {
		case backslash && s[i] == '\\':
			i += 2
		case s[i] == q:
			if i+1 < len(s) && s[i+1] == q {
				i += 2
				continue
			}
			return i + 1, nil
		default:
			i++
		}
	}
	return 0, fmt.Errorf("unterminated quoted text starting at %d", start)
}

func isIdentStart(s string, i int) bool {
	c := s[i]
	if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
		return true
	}
	if c >= utf8.RuneSelf {
		r, _ := utf8.DecodeRuneInString(s[i:])
		return unicode.IsLetter(r)
	}
	return false
}

func isIdentPart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isIdentPartAt(s string, i int) bool {
	if s[i] >= utf8.RuneSelf {
		r, _ := utf8.DecodeRuneInString(s[i:])
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	return isIdentPart(s[i])
}
