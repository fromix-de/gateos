package sysset

import (
	"strconv"
	"testing"
	"time"
)

func TestParseBoot(t *testing.T) {
	want := time.Date(2026, 12, 22, 22, 35, 29, 0, time.Local)
	for _, text := range []string{strconv.FormatInt(want.Unix(), 10), "Tue Dec 22 22:35:29 2026"} {
		if got, err := parseBoot(text); err != nil || !got.Equal(want) {
			t.Errorf("%q: %v, %v", text, got, err)
		}
	}
	for _, bad := range []string{"", "0", "-5"} {
		if _, err := parseBoot(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseMemory(t *testing.T) {
	const line = "42 processes: 40 idle\nMemory: Real: 100M/1214M act/tot Free: 738M Cache: 305M Swap: 0K/2099M"
	m, err := parseMemory(line, 2<<30)
	if err != nil || m.Size != "2.0 GiB" || m.Active != "100.0 MiB" || m.Free != "738.0 MiB" || m.Cache != "305.0 MiB" || m.Capacity != "5%" {
		t.Errorf("%+v, %v", m, err)
	}
	for _, bad := range []string{"", "Memory: Real: ?"} {
		if _, err := parseMemory(bad, 2<<30); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := parseMemory(line, 0); err == nil {
		t.Error("unknown size accepted")
	}
}

func TestParseSwap(t *testing.T) {
	s := parseSwap("total: 2149578 1K-blocks allocated, 1024 used, 2148554 available")
	if s == nil || s.Size != "2.0 GiB" || s.Used != "1.0 MiB" || s.Capacity != "1%" {
		t.Errorf("%+v", s)
	}
	if s := parseSwap("total: 2149578 1K-blocks allocated, 0 used, 2149578 available"); s == nil || s.Capacity != "0%" {
		t.Errorf("unused: %+v", s)
	}
	for _, none := range []string{"no swap devices configured", "total: 0 1K-blocks allocated, 0 used, 0 available"} {
		if s := parseSwap(none); s != nil {
			t.Errorf("%q: %+v", none, s)
		}
	}
}
