package mgmt

import (
	"maps"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/profile"
)

// fill puts the values into a template. It fails if one is missing.
func fill(template string, values map[string]string) (string, bool) {
	complete := true
	text := placeholder.ReplaceAllStringFunc(template, func(key string) string {
		if v := values[key]; v != "" {
			return v
		}
		complete = false
		return key
	})
	return text, complete
}

// migrate carries the packet filter files from the old templates to those of
// this version. A file already follows the new template, or it is exactly the
// old one with the values of the system, or it has local changes. With local
// changes in one of them neither may be replaced, since the rules belong
// together; next then holds the proposals. Values that are unknown because
// of the local changes stay as placeholders.
func migrate(p profile.Profile, base, old change.Snapshot) (next change.Snapshot, local map[string]bool) {
	next, local = base, map[string]bool{}
	files := []struct {
		path, live, old, template string
		next                      *string
	}{
		{mainPF, base.Primary, old.Primary, gateos.PFTemplate, &next.Primary},
		{p.PFFile(), base.Related, old.Related, p.Rules, &next.Related},
	}
	values := map[string]string{}
	state := make([]string, len(files))
	for i, f := range files {
		for name, template := range map[string]string{"new": f.template, "old": f.old} {
			own := map[string]string{}
			if _, err := matchAll(f.live, template, own); err != nil {
				continue
			}
			maps.Copy(values, own)
			if text, _ := fill(f.old, own); name == "new" || state[i] == "" && text == f.live {
				state[i] = name
			}
		}
	}
	for i, f := range files {
		if state[i] == "new" {
			continue
		}
		text, complete := fill(f.template, values)
		*f.next = text
		if state[i] == "" || !complete {
			local[f.path] = true
		}
	}
	if len(local) > 0 {
		// The files refer to each other: with one of them kept, the other one
		// stays as well.
		for i, f := range files {
			if _, ok := local[f.path]; !ok && state[i] != "new" {
				local[f.path] = false
			}
		}
	}
	return next, local
}
