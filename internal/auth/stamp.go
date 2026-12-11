package auth

import (
	"os"
	"syscall"
)

// stamp tells whether a file changed since it was read. The mtime comes from
// a coarse clock and a password change keeps the size, so the inode (every
// save renames a new file in) and the ctime (which a copy cannot set back)
// go in too. The zero value is no file.
type stamp struct {
	mtime, ctime int64 // UnixNano
	size         int64
	ino          uint64
}

// stampOf is the stamp of a file's info. Without the system's stat it has
// the mtime and size only.
func stampOf(info os.FileInfo) stamp {
	s := stamp{mtime: info.ModTime().UnixNano(), size: info.Size()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		s.ctime = st.Ctim.Nano()
		s.ino = st.Ino
	}
	return s
}
