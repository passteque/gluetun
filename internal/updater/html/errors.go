package html

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/net/html"
)

func WrapError(sentinelError error, node *html.Node) error {
	return fmt.Errorf("%w: in HTML code: %s",
		sentinelError, summarizeHTML(node))
}

func WrapWarning(warning string, node *html.Node) string {
	return fmt.Sprintf("%s: in HTML code: %s",
		warning, summarizeHTML(node))
}

// summarizeHTML renders the node and returns a short summary of it,
// made of the first and last characters of the rendered HTML code,
// separated by an ellipsis, and with any whitespace run collapsed to
// a single space. The complete HTML code is not of any use in a log line,
// since it can be obtained again by fetching the source web page.
func summarizeHTML(node *html.Node) (summarized string) {
	stringBuffer := bytes.NewBufferString("")
	err := html.Render(stringBuffer, node)
	if err != nil {
		panic(err)
	}

	runes := []rune(strings.Join(strings.Fields(stringBuffer.String()), " "))

	const (
		firstCharacters = 20
		lastCharacters  = 20
		ellipsis        = "..."
	)
	const minLength = firstCharacters + len(ellipsis) + lastCharacters
	if len(runes) <= minLength {
		return string(runes)
	}

	return string(runes[:firstCharacters]) + ellipsis +
		string(runes[len(runes)-lastCharacters:])
}
