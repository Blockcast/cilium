// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRecords(t *testing.T) {
	valid := `[{"kernel":"k","collection":"c","build":"0","load":"0","program":"p","insns_processed":1,"stack_depth":0,"map_count":0}]`
	renamed := `[{"kernel":"k","collection":"c","build":"0","load":"0","program":"p","insns":1,"stack_depth":0,"map_count":0}]`

	for name, tc := range map[string]struct {
		input   string
		wantErr bool
	}{
		"valid":       {valid, false},
		"renamed key": {renamed, true},
		"empty":       {`[]`, true},
		"null":        {`null`, true},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "records.json")
			if err := os.WriteFile(path, []byte(tc.input), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRecords(path); (err != nil) != tc.wantErr {
				t.Fatalf("loadRecords() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
