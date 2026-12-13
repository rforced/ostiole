package nft

import (
	"context"
	"errors"
	"testing"
	"time"

	"ostiole/internal/netnstest"
)

func TestTheGateProbesInKernel(t *testing.T) {
	if !netnstest.Enter(t, "nft") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	x := &Exec{}
	if _, err := x.GateLoaded(ctx, "geo"); !errors.Is(err, ErrNoTable) {
		t.Errorf("GateLoaded with no table: %v, want ErrNoTable", err)
	}
	if _, err := x.SetExists(ctx, "alias_geo_v4"); !errors.Is(err, ErrNoTable) {
		t.Errorf("SetExists with no table: %v, want ErrNoTable", err)
	}
	cfg := loadConfig(t, "testdata/proxy.json")
	cfg.Aliases = append(cfg.Aliases, geoAlias())
	ruleset, err := RenderWithFeeds(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Apply(ctx, ruleset); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		got  func() (bool, error)
		want bool
	}{
		{"an empty gate", func() (bool, error) { return x.GateLoaded(ctx, "geo") }, false},
		{"no gate", func() (bool, error) { return x.GateLoaded(ctx, "other") }, false},
		{"a set", func() (bool, error) { return x.SetExists(ctx, "alias_geo_v4") }, true},
		{"no set", func() (bool, error) { return x.SetExists(ctx, "alias_other_v4") }, false},
	} {
		if got, err := tc.got(); err != nil || got != tc.want {
			t.Errorf("%s: %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if err := x.Apply(ctx, "add element inet ostiole alias_geo_ready { "+gateElement+" }\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := x.GateLoaded(ctx, "geo"); err != nil || !got {
		t.Errorf("a full gate: %v, %v", got, err)
	}
}
