package change

import (
	"fmt"
	"os"
	"syscall"
)

func identity(info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d:%d:%d", st.Dev, st.Ino, st.Uid, st.Gid)
}
