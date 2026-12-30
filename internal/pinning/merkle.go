package pinning

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Root separates leaves from branches, sorts slash paths bytewise and promotes odd nodes.
func Root(files map[string]string) string {
	names := keys(files)
	nodes := make([][32]byte, 0, len(names))
	for _, k := range names {
		nodes = append(nodes, sha256.Sum256([]byte("\x00"+k+"\x00"+files[k])))
	}
	if len(nodes) == 0 {
		nodes = append(nodes, sha256.Sum256(nil))
	}
	for len(nodes) > 1 {
		next := nodes[:0]
		for i := 0; i < len(nodes); i += 2 {
			h := nodes[i]
			if i+1 < len(nodes) {
				b := [65]byte{1}
				copy(b[1:], h[:])
				copy(b[33:], nodes[i+1][:])
				h = sha256.Sum256(b[:])
			}
			next = append(next, h)
		}
		nodes = next
	}
	return hex.EncodeToString(nodes[0][:])
}

func Text(name string) bool {
	switch strings.ToLower(name[strings.LastIndex(name, ".")+1:]) {
	case "png", "jpg", "jpeg", "ico", "webp", "woff", "woff2", "ttf", "map", "gif", "zip", "vsix", "exe", "dll", "so", "dylib", "scr", "pdf", "wasm", "mp4", "mp3", "node", "blend", "fbx", "glb", "pdb", "eot", "otf", "bmp", "class", "pyc", "tar", "gz", "7z", "rar", "wav", "webm", "avi", "obj", "a", "lib", "bin":
		return false
	}
	return true
}
