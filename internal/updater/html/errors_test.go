package html

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_WrapError(t *testing.T) {
	t.Parallel()

	errNotFound := errors.New("div not found")

	testCases := map[string]struct {
		nodeHTML   string
		errMessage string
	}{
		"short_html_code_is_not_truncated": {
			nodeHTML:   "",
			errMessage: "div not found: in HTML code: <html><head></head><body></body></html>",
		},
		"long_html_code_is_truncated": {
			nodeHTML: "<p>hello world</p>",
			errMessage: "div not found: in HTML code: " +
				"<html><head></head><...ld</p></body></html>",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTML(t, testCase.nodeHTML)

			err := WrapError(errNotFound, node)

			assert.ErrorIs(t, err, errNotFound)
			assert.EqualError(t, err, testCase.errMessage)
		})
	}
}

func Test_WrapWarning(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		warning  string
		nodeHTML string
		expected string
	}{
		"whitespace_is_collapsed": {
			warning:  "attribute not found",
			nodeHTML: "a\n  b",
			expected: "attribute not found: in HTML code: " +
				"<html><head></head><body>a b</body></html>",
		},
		"html_code_is_truncated": {
			warning:  "attribute not found",
			nodeHTML: `<div class="locations"><p>hello world</p></div>`,
			expected: "attribute not found: in HTML code: " +
				"<html><head></head><...</div></body></html>",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTML(t, testCase.nodeHTML)

			warning := WrapWarning(testCase.warning, node)

			assert.Equal(t, testCase.expected, warning)
		})
	}
}

func Test_summarizeHTML(t *testing.T) {
	t.Parallel()

	const (
		firstCharacters = 20
		lastCharacters  = 20
		ellipsis        = "..."
	)
	const maxSummarizedLength = firstCharacters + len(ellipsis) + lastCharacters

	testCases := map[string]struct {
		nodeHTML string
		// expected is used when set, otherwise the summarized HTML code is only
		// checked against the maximum length.
		expected string
		prefix   string
		suffix   string
	}{
		"empty_document": {
			nodeHTML: "",
			expected: "<html><head></head><body></body></html>",
		},
		"large_document": {
			nodeHTML: "<div>" + strings.Repeat("x", 4096) + "</div>",
			prefix:   "<html><head></head><",
			suffix:   "</div></body></html>",
		},
		"multi_byte_characters_are_not_split": {
			nodeHTML: strings.Repeat("a", 32) + "🇨🇦",
			prefix:   "<html><head></head><",
			suffix:   "aaaa🇨🇦</body></html>",
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			node := parseTestHTML(t, testCase.nodeHTML)

			summarized := summarizeHTML(node)

			if testCase.expected != "" {
				assert.Equal(t, testCase.expected, summarized)
				return
			}

			runes := []rune(summarized)
			require.Len(t, runes, maxSummarizedLength)
			assert.True(t, utf8.ValidString(summarized))
			assert.Contains(t, summarized, ellipsis)
			assert.Equal(t, testCase.prefix, string(runes[:firstCharacters]))
			assert.Equal(t, testCase.suffix, string(runes[len(runes)-lastCharacters:]))
		})
	}
}
