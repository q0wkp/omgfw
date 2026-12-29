// Package data holds the tables of applications that come with the program. Each is compressed, sealed with the key
// below, and cut into volumes of at most 100 MB: apps.bin.001, apps.bin.002 and so on. They are unpacked once, when
// the program reads them.
package data

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
)

//go:embed *.bin.*
var volumes embed.FS

// Tables are the names of the tables; apps is the file apps.tsv.
var Tables = []string{"apps", "names", "patterns", "addresses"}

// MaxVolume is the most bytes a volume has.
const MaxVolume = 100_000_000

var key = sha256.Sum256([]byte("omgfw: tables of applications"))

func sealer() (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Open returns the text of a table that comes with the program.
func Open(table string) (io.ReadCloser, error) {
	return Unpack(volumes, table)
}

// VolumeName is the file of a table's volume n, counted from 1.
func VolumeName(table string, n int) string {
	return fmt.Sprintf("%s.bin.%03d", table, n)
}

// Unpack returns the text of a table from its volumes among files.
func Unpack(files fs.FS, table string) (io.ReadCloser, error) {
	var packed []byte
	for n := 1; ; n++ {
		volume, err := fs.ReadFile(files, VolumeName(table, n))
		if errors.Is(err, fs.ErrNotExist) && n > 1 {
			break
		}
		if err != nil {
			return nil, err
		}
		packed = append(packed, volume...)
	}
	aead, err := sealer()
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(packed) < n {
		return nil, fmt.Errorf("the table %s is cut off", table)
	}
	compressed, err := aead.Open(nil, packed[:n], packed[n:], []byte(table))
	if err != nil {
		return nil, fmt.Errorf("the table %s cannot be unpacked, or a volume is missing: %w", table, err)
	}
	return gzip.NewReader(bytes.NewReader(compressed))
}

// Pack returns the volumes of a table, each of at most limit bytes. The same text gives the same bytes.
func Pack(table string, text []byte, limit int) ([][]byte, error) {
	var compressed bytes.Buffer
	z, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := z.Write(text); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	aead, err := sealer()
	if err != nil {
		return nil, err
	}
	// The nonce comes from the content, so that it differs whenever the content does.
	sum := sha256.Sum256(append([]byte(table+"\n"), compressed.Bytes()...))
	nonce := sum[:aead.NonceSize()]
	packed := aead.Seal(bytes.Clone(nonce), nonce, compressed.Bytes(), []byte(table))
	return slices.Collect(slices.Chunk(packed, limit)), nil
}
