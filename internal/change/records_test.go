package change

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	kept := struct{ A int }{7}
	if err := ReadJSON(path, &kept); err != nil || kept.A != 7 {
		t.Errorf("missing record: %+v, %v", kept, err)
	}
	if text, err := ReadOptional(path); err != nil || text != "" {
		t.Errorf("missing text: %q, %v", text, err)
	}
	if err := os.WriteFile(path, []byte(`{"A":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReadJSON(path, &kept); err != nil || kept.A != 3 {
		t.Errorf("record: %+v, %v", kept, err)
	}
	if text, err := ReadOptional(path); err != nil || text != `{"A":3}` {
		t.Errorf("text: %q, %v", text, err)
	}
	if err := os.WriteFile(path, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReadJSON(path, &kept); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("damaged record: %v", err)
	}
}
