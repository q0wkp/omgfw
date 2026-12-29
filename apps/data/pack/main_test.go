package main

import (
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/q0wkp/omgfw/apps/data"
)

// TestVolumes packs a table that needs several volumes, and then a smaller one in its place.
func TestVolumes(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	write := func(table string, n int) []byte {
		text := make([]byte, n)
		r := rand.New(rand.NewPCG(1, uint64(n)))
		for i := range text {
			text[i] = byte(r.Uint32())
		}
		if err := os.WriteFile(filepath.Join(from, table+".tsv"), text, 0o600); err != nil {
			t.Fatal(err)
		}
		return text
	}
	for _, table := range data.Tables {
		write(table, 100)
	}
	const limit = 1000
	for _, n := range []int{4500, 1500} {
		text := write("names", n)
		if err := pack(from, to, limit); err != nil {
			t.Fatal(err)
		}
		files, _ := filepath.Glob(filepath.Join(to, "names.bin.*"))
		if want := n/limit + 1; len(files) != want {
			t.Errorf("%d bytes: %d volumes, want %d", n, len(files), want)
		}
		for _, file := range files {
			if info, err := os.Stat(file); err != nil || info.Size() > limit {
				t.Errorf("%s has %d bytes (%v)", file, info.Size(), err)
			}
		}
		f, err := data.Unpack(os.DirFS(to), "names")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(f); err != nil || string(got) != string(text) {
			t.Errorf("%d bytes: the table came back otherwise (%v)", n, err)
		}
	}
	if err := os.Remove(filepath.Join(to, "names.bin.002")); err != nil {
		t.Fatal(err)
	}
	if _, err := data.Unpack(os.DirFS(to), "names"); err == nil {
		t.Error("a table that lacks a volume was unpacked")
	}
}
