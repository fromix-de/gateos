package console

import "strings"

// Flags reads the options at the start of the arguments like getopt(3).
// In spec a colon follows an option that takes a value. Options without a
// value can be written together (-jn), a value can follow its option
// directly (-T0) or as the next argument (-T 0), and -- ends the options.
// It returns the options given, the remaining arguments and whether all
// options were valid.
func Flags(args []string, spec string) (map[byte]string, []string, bool) {
	given := map[byte]string{}
	for len(args) > 0 {
		word := args[0]
		if len(word) < 2 || word[0] != '-' {
			break
		}
		args = args[1:]
		if word == "--" {
			break
		}
		for i := 1; i < len(word); i++ {
			at := strings.IndexByte(spec, word[i])
			if at < 0 || word[i] == ':' {
				return nil, nil, false
			}
			if !strings.HasPrefix(spec[at+1:], ":") {
				given[word[i]] = ""
				continue
			}
			value := word[i+1:]
			if value == "" {
				if len(args) == 0 {
					return nil, nil, false
				}
				value, args = args[0], args[1:]
			}
			given[word[i]] = value
			break
		}
	}
	return given, args, true
}
