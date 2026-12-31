// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"
)

const (
	maxExpanded   = 2048 // characters of a pattern with its fragments
	maxMatchRunes = 256
	maxGap        = 80
)

var (
	placeholder     = regexp.MustCompile(`<[a-z][a-z0-9]*>`)
	gapName         = regexp.MustCompile(`^g[0-9]+$`)
	ignoreCaseGroup = regexp.MustCompile(`\(\?[a-zA-Z-]*i`)
)

// The reasons never hold any part of the pattern.
var (
	errGap        = errors.New("a gap must be from g1 to g80")
	errExpanded   = errors.New("too long with its fragments")
	errSyntax     = errors.New("not a valid RE2 expression")
	errUnbounded  = errors.New("must not repeat without a limit")
	errCapture    = errors.New("must not have capture groups")
	errTextEdge   = errors.New("must not look for the start or end of the text")
	errIgnoreCase = errors.New("must be written in lower case, without the i flag")
	errNUL        = errors.New("must not match a NUL byte")
	errEmptyMatch = errors.New("must not match an empty text")
	errTooLong    = errors.New("can match more than 256 characters")
)

// expand replaces the fragments and gaps in a pattern. Other text in angle
// brackets is literal.
func expand(pattern string, fragments map[string]string) (string, error) {
	var err error
	out := placeholder.ReplaceAllStringFunc(pattern, func(s string) string {
		name := s[1 : len(s)-1]
		if gapName.MatchString(name) {
			if n, convErr := strconv.Atoi(name[1:]); convErr != nil || n < 1 || n > maxGap {
				err = errGap
			}
			return `(?:[^.!?\x00]{0,` + name[1:] + `})`
		}
		if f, ok := fragments[name]; ok {
			return "(?:" + f + ")"
		}
		return s
	})
	if err == nil && utf8.RuneCountInString(out) > maxExpanded {
		err = errExpanded
	}
	return out, err
}

// size is the length of the shortest match in runes, and of the longest in runes
// and bytes.
type size struct{ min, max, maxBytes int }

// compile compiles an expanded pattern and checks that it has the properties the
// matcher relies on.
func compile(expanded string) (*regexp.Regexp, size, error) {
	if ignoreCaseGroup.MatchString(expanded) {
		return nil, size{}, errIgnoreCase
	}
	tree, err := syntax.Parse(expanded, syntax.Perl)
	if err != nil {
		return nil, size{}, errSyntax
	}
	s, err := measure(tree)
	switch {
	case err != nil:
		return nil, size{}, err
	case s.min == 0:
		return nil, size{}, errEmptyMatch
	case s.max > maxMatchRunes:
		return nil, size{}, errTooLong
	}
	re, err := regexp.Compile(expanded)
	if err != nil {
		return nil, size{}, errSyntax
	}
	return re, s, nil
}

func measure(re *syntax.Regexp) (size, error) {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return size{}, nil
	case syntax.OpBeginText, syntax.OpEndText:
		return size{}, errTextEdge
	case syntax.OpCapture:
		return size{}, errCapture
	case syntax.OpStar, syntax.OpPlus:
		return size{}, errUnbounded
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return size{}, errNUL
	case syntax.OpLiteral:
		if slices.Contains(re.Rune, 0) {
			return size{}, errNUL
		}
		if slices.ContainsFunc(re.Rune, func(r rune) bool { return r != unicode.ToLower(r) }) {
			return size{}, errIgnoreCase
		}
		return size{len(re.Rune), len(re.Rune), len(string(re.Rune))}, nil
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return size{}, errSyntax
		}
		if re.Rune[0] == 0 {
			return size{}, errNUL
		}
		return size{1, 1, max(1, utf8.RuneLen(re.Rune[len(re.Rune)-1]))}, nil
	case syntax.OpQuest, syntax.OpRepeat:
		if re.Op == syntax.OpRepeat && re.Max < 0 {
			return size{}, errUnbounded
		}
		s, err := measure(re.Sub[0])
		if re.Op == syntax.OpQuest {
			return size{0, s.max, s.maxBytes}, err
		}
		return size{s.min * re.Min, s.max * re.Max, s.maxBytes * re.Max}, err
	case syntax.OpConcat, syntax.OpAlternate:
		var total size
		for i, sub := range re.Sub {
			s, err := measure(sub)
			if err != nil {
				return size{}, err
			}
			switch {
			case re.Op == syntax.OpConcat:
				total = size{total.min + s.min, total.max + s.max, total.maxBytes + s.maxBytes}
			case i == 0:
				total = s
			default:
				total = size{min(total.min, s.min), max(total.max, s.max), max(total.maxBytes, s.maxBytes)}
			}
		}
		return total, nil
	default:
		return size{}, errSyntax
	}
}
