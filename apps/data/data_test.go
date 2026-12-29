package data

import (
	"bytes"
	"io"
	"testing"
	"testing/fstest"
)

func TestPack(t *testing.T) {
	text := []byte("id\tname\n1\tone.example\n")
	packed, err := Pack("names", text, MaxVolume)
	if err != nil || len(packed) != 1 {
		t.Fatalf("%d volumes (%v)", len(packed), err)
	}
	if again, err := Pack("names", text, MaxVolume); err != nil || !bytes.Equal(packed[0], again[0]) {
		t.Errorf("the same table gave other bytes (%v)", err)
	}
	unpack := func(table string, volume []byte) ([]byte, error) {
		f, err := Unpack(fstest.MapFS{VolumeName(table, 1): {Data: volume}}, table)
		if err != nil {
			return nil, err
		}
		return io.ReadAll(f)
	}
	if got, err := unpack("names", packed[0]); err != nil || !bytes.Equal(got, text) {
		t.Errorf("came back as %q (%v)", got, err)
	}
	if bytes.Contains(packed[0], []byte("one.example")) {
		t.Error("a name can be read in the packed table")
	}
	changed := bytes.Clone(packed[0])
	changed[len(changed)-1] ^= 1
	for what, volume := range map[string][]byte{"cut off": packed[0][:5], "changed": changed} {
		if _, err := unpack("names", volume); err == nil {
			t.Errorf("a table that is %s was unpacked", what)
		}
	}
	if _, err := unpack("apps", packed[0]); err == nil {
		t.Error("a table was taken for another")
	}
}
