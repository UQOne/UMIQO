package logix

import (
	"fmt"
	"strconv"
	"unicode"
)

type tokenKind uint8

const (
	tEOF tokenKind = iota
	tIdent
	tNumber
	tContract
	tFn
	tState
	tReturn
	tInt
	tEvent
	tEmit
	tPermission
	tLBrace
	tRBrace
	tLParen
	tRParen
	tColon
	tComma
	tSemicolon
	tAssign
	tPlusAssign
	tMinusAssign
)

type token struct {
	kind tokenKind
	text string
	pos  int
}

func lex(src string) ([]token, error) {
	runes := []rune(src)
	out := []token{}
	keywords := map[string]tokenKind{"contract": tContract, "fn": tFn, "state": tState, "return": tReturn, "int": tInt, "event": tEvent, "emit": tEmit, "permission": tPermission}
	for i := 0; i < len(runes); {
		if unicode.IsSpace(runes[i]) {
			i++
			continue
		}
		if runes[i] == '/' && i+1 < len(runes) && runes[i+1] == '/' {
			for i < len(runes) && runes[i] != '\n' {
				i++
			}
			continue
		}
		start := i
		if unicode.IsLetter(runes[i]) || runes[i] == '_' {
			i++
			for i < len(runes) && (unicode.IsLetter(runes[i]) || unicode.IsDigit(runes[i]) || runes[i] == '_') {
				i++
			}
			word := string(runes[start:i])
			kind := tIdent
			if k, ok := keywords[word]; ok {
				kind = k
			}
			out = append(out, token{kind, word, start})
			continue
		}
		if unicode.IsDigit(runes[i]) {
			i++
			for i < len(runes) && unicode.IsDigit(runes[i]) {
				i++
			}
			out = append(out, token{tNumber, string(runes[start:i]), start})
			continue
		}
		single := map[rune]tokenKind{'{': tLBrace, '}': tRBrace, '(': tLParen, ')': tRParen, ':': tColon, ',': tComma, ';': tSemicolon}
		if k, ok := single[runes[i]]; ok {
			out = append(out, token{k, string(runes[i]), i})
			i++
			continue
		}
		if runes[i] == '=' {
			out = append(out, token{tAssign, "=", i})
			i++
			continue
		}
		if (runes[i] == '+' || runes[i] == '-') && i+1 < len(runes) && runes[i+1] == '=' {
			k := tPlusAssign
			if runes[i] == '-' {
				k = tMinusAssign
			}
			out = append(out, token{k, string(runes[i : i+2]), i})
			i += 2
			continue
		}
		return nil, fmt.Errorf("unexpected character %q at %d", runes[i], i)
	}
	out = append(out, token{kind: tEOF, pos: len(runes)})
	return out, nil
}

func number(t token) (int64, error) { return strconv.ParseInt(t.text, 10, 64) }
