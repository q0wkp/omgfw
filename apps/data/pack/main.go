// Command pack makes the packed tables of applications from a directory of them (apps.tsv, names.tsv, patterns.tsv,
// addresses.tsv), in place of those that are there:
//
//	go run ./apps/data/pack <DIRECTORY> <OUTPUT_DIRECTORY>
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/q0wkp/omgfw/apps/data"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: pack <DIRECTORY> <OUTPUT_DIRECTORY>")
		os.Exit(2)
	}
	if err := pack(os.Args[1], os.Args[2], data.MaxVolume); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func pack(from, to string, limit int) error {
	packed := make(map[string][][]byte)
	for _, table := range data.Tables {
		text, err := os.ReadFile(filepath.Join(from, table+".tsv"))
		if err != nil {
			return err
		}
		if packed[table], err = data.Pack(table, text, limit); err != nil {
			return err
		}
	}
	for _, table := range data.Tables {
		// A table that got smaller has fewer volumes
		old, err := filepath.Glob(filepath.Join(to, table+".bin.*"))
		if err != nil {
			return err
		}
		for _, file := range old {
			if err := os.Remove(file); err != nil {
				return err
			}
		}
		for i, volume := range packed[table] {
			if err := os.WriteFile(filepath.Join(to, data.VolumeName(table, i+1)), volume, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
