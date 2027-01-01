package startup

import "testing"

func TestWithBoot(t *testing.T) {
	for in, want := range map[string]string{
		"":                                bootLine + "\n",
		"echo a\n":                        "echo a\n" + bootLine + "\n",
		"echo a\n\n" + bootLine + "\nb\n": "echo a\n\n" + bootLine + "\nb\n",
		// Other calls, for example from a restored backup.
		"a\n" + gatectlBin + " net boot\nb\n\t" + gatectlBin + " outbound sync\n": "a\n" + bootLine + "\nb\n",
	} {
		if got := withBoot(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
