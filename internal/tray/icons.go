package tray

import (
	"encoding/binary"
	"math"
)

func segment(x, y, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	u := min(1.0, max(0.0, ((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(x-ax-u*dx, y-ay-u*dy)
}

// A 32-bit, bottom-up BGRA icon with a DWORD-aligned monochrome mask.
// Four subpixels per axis keep the shield and glyph sharp at 16–64 px.
func shield(state level, size int) []byte {
	size = min(64, max(16, size))
	stride := 4 * ((size + 31) / 32)
	mask := 40 + 4*size*size
	b := make([]byte, mask+stride*size)
	le := binary.LittleEndian
	le.PutUint32(b, 40)
	le.PutUint32(b[4:], uint32(size))
	le.PutUint32(b[8:], uint32(size*2))
	le.PutUint16(b[12:], 1)
	le.PutUint16(b[14:], 32)
	le.PutUint32(b[20:], uint32(len(b)-40))
	color := [3][3]int{{56, 194, 44}, {25, 182, 255}, {70, 63, 246}}[state]
	for j := 0; j < size; j++ {
		for i := 0; i < size; i++ {
			var sum [4]int
			for sy := 0; sy < 4; sy++ {
				for sx := 0; sx < 4; sx++ {
					x := (float64(4*i+sx)+0.5)*4/float64(size) - 8
					y := (float64(4*j+sy) + 0.5) * 4 / float64(size)
					ax := math.Abs(x)
					if ax > 6.55 || y < 0.45+ax*0.36 || y > 15.65-ax*0.5-ax*ax*0.122 {
						continue
					}
					ink := false
					switch state {
					case protected:
						ink = min(segment(x, y, -3.15, 7.75, -.75, 10), segment(x, y, -.75, 10, 3.35, 5.6)) < 1.02
					case warning:
						ink = segment(x, y, 0, 4.6, 0, 8.35) < 1.02 || math.Hypot(x, y-11.05) < 1.12
					case critical:
						ink = min(segment(x, y, -2.5, 5.3, 2.5, 10.3), segment(x, y, -2.5, 10.3, 2.5, 5.3)) < 1.04
					}
					for k, v := range color {
						if ink {
							v = 255
							if state == warning {
								v = 30
							}
						}
						sum[k] += v
					}
					sum[3] += 255
				}
			}
			row := size - 1 - j
			off := 40 + 4*(row*size+i)
			for k, v := range sum {
				b[off+k] = byte(v / 16)
			}
			if sum[3] == 0 {
				b[mask+row*stride+i/8] |= 128 >> uint(i%8)
			}
		}
	}
	return b
}
