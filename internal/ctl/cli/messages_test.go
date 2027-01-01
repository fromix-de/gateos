package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

// TestMessagesTranslated: the web interface can show every message of
// gatectl in German, and libgate keeps no translation without a message.
func TestMessagesTranslated(t *testing.T) {
	german := gatectl.Messages("de")
	used := map[string]bool{}
	word := regexp.MustCompile(`[a-z]{3}`)
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			f, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || f.Sel.Name != "Errorf" && f.Sel.Name != "Textf" {
				return true
			}
			if pkg, ok := f.X.(*ast.Ident); !ok || pkg.Name != "gatectl" {
				return true
			}
			at := files.Position(call.Pos())
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s: the format must be a literal", at)
				return true
			}
			format, _ := strconv.Unquote(literal.Value)
			used[format] = true
			if got := len(gatectl.Verbs(format)); got != len(call.Args)-1 {
				t.Errorf("%s: %d verbs, %d arguments", at, got, len(call.Args)-1)
			}
			text, ok := german[format]
			switch {
			case !ok && word.MatchString(regexp.MustCompile(`%[a-z]`).ReplaceAllString(format, "")):
				t.Errorf("%s: no translation of %q", at, format)
			case ok && !slices.Equal(gatectl.Verbs(text), gatectl.Verbs(format)):
				t.Errorf("%s: other verbs in the translation of %q", at, format)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for format := range german {
		if !used[format] {
			t.Errorf("translation without message: %q", format)
		}
	}
}
