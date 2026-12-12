package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mailcow.conf")
	os.WriteFile(p, []byte("# x\nMAILCOW_HOSTNAME=mail.example.com\nREDISPASS=s3cret\nOTHER=1\n"), 0600)
	if got, err := confValue(p, "REDISPASS"); err != nil || got != "s3cret" {
		t.Fatalf("got %q %v", got, err)
	}
	if got, _ := confValue(p, "MAILCOW_HOSTNAME"); got != "mail.example.com" {
		t.Fatalf("got %q", got)
	}
	if _, err := confValue(p, "MISSING"); err == nil {
		t.Fatal("want error")
	}
}
