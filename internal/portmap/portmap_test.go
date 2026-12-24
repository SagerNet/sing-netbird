package portmap_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-netbird/internal/portmap"
	N "github.com/sagernet/sing/common/network"
)

func TestManagerLifecycle(t *testing.T) {
	t.Parallel()

	changed := make(chan struct{}, 2)
	mgr := portmap.NewManager(portmap.ManagerOptions{
		BindDialer: func(string, int, netip.Addr) N.Dialer { return N.SystemDialer },
		OnChange: func() {
			changed <- struct{}{}
		},
	})
	defer mgr.Close()

	ctx := context.Background()
	mgr.UpdateConfig(ctx, portmap.Config{})
	if m := mgr.Mapping(); m.Address.IsValid() {
		t.Fatalf("expected empty mapping for empty config, got %+v", m)
	}
	mgr.UpdateConfig(ctx, portmap.Config{
		Local:   netip.MustParseAddrPort("127.0.0.1:51820"),
		Gateway: netip.MustParseAddr("127.0.0.1"),
	})
	mgr.Close()
	if m := mgr.Mapping(); m.Address.IsValid() {
		t.Fatalf("expected empty mapping after Close, got %+v", m)
	}
}
