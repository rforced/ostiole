package services

import (
	"context"
	"strings"

	"ostiole/internal/dnsblock"
	"ostiole/internal/model"
	"ostiole/internal/network"
)

// Bundle applies several service backends as one, so the engine keeps a
// single services hook and one snapshot to revert to. File names are
// prefixed with the backend's name ("dnsmasq/ostiole.conf"), and the
// backends are applied in order: the resolver comes up before the
// forwarder that points at it.
type Bundle struct {
	backends []network.Backend
}

var _ network.Backend = (*Bundle)(nil)

// NewBundle returns the production services: the dialled sessions and the
// wireless networks first, because an interface has to exist before
// anything serves on it, then the resolver, then the blocklist, then the
// forwarder that reads the blocklist and points at the resolver. The time
// service follows it, because it looks its servers up through it, then
// Tailscale, because the forward for tailnet names has to be in place
// first, then the OpenVPN tunnels, which look their servers up too, and
// the proxy after that. The mapping service comes last, because it
// restarts into a table that has just been rebuilt.
func NewBundle(blocklists *dnsblock.Cache, configDir string, store CertSource) *Bundle {
	return &Bundle{backends: []network.Backend{
		NewPPPoE(), NewWireless(configDir), NewUnbound(), NewDNSBlock(blocklists), New(), NewNTP(),
		NewTailscale(configDir), NewOpenVPN(configDir), NewProxy(configDir, store), NewUPnP(),
	}}
}

// SetSelfCertificate points the proxy at the pair the web UI serves, when
// it is not the default one under the configuration directory.
func (b *Bundle) SetSelfCertificate(cert, key string) {
	for _, back := range b.backends {
		if p, ok := back.(*Proxy); ok {
			p.SelfCert, p.SelfKey = cert, key
		}
	}
}

// Preflighter is a backend that can refuse a plan before anything has been
// applied. It is the same shape as the engine's, declared here so the
// services do not have to import it.
type Preflighter interface {
	Preflight(ctx context.Context, files network.Files) error
}

// Preflight implements the engine's Preflighter, asking every backend that
// has an opinion.
func (b *Bundle) Preflight(ctx context.Context, files network.Files) error {
	for _, back := range b.backends {
		p, ok := back.(Preflighter)
		if !ok {
			continue
		}
		if err := p.Preflight(ctx, split(files, back.Name())); err != nil {
			return err
		}
	}
	return nil
}

// Committer is a backend that is told when an apply was committed. It is
// the same shape as the engine's, declared here so the services do not have
// to import it.
type Committer interface {
	Committed(before, after network.Files, c network.Commit) error
}

// Committed implements the engine's Committer, handing each backend that
// wants to know its own files. The first error is returned once every
// backend was told.
func (b *Bundle) Committed(before, after network.Files, c network.Commit) error {
	var first error
	for _, back := range b.backends {
		cm, ok := back.(Committer)
		if !ok {
			continue
		}
		if err := cm.Committed(split(before, back.Name()), split(after, back.Name()), c); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// NewBundleOf composes the given backends, in apply order.
func NewBundleOf(backends ...network.Backend) *Bundle {
	return &Bundle{backends: backends}
}

// Name implements network.Backend.
func (b *Bundle) Name() string {
	names := make([]string, 0, len(b.backends))
	for _, back := range b.backends {
		names = append(names, back.Name())
	}
	return strings.Join(names, "+")
}

// Render implements network.Backend.
func (b *Bundle) Render(cfg *model.Config) (network.Files, error) {
	out := network.Files{}
	for _, back := range b.backends {
		files, err := back.Render(cfg)
		if err != nil {
			return nil, err
		}
		merge(out, back.Name(), files)
	}
	return out, nil
}

// Snapshot implements network.Backend.
func (b *Bundle) Snapshot() (network.Files, error) {
	out := network.Files{}
	for _, back := range b.backends {
		files, err := back.Snapshot()
		if err != nil {
			return nil, err
		}
		merge(out, back.Name(), files)
	}
	return out, nil
}

// Apply implements network.Backend, handing each backend its own files.
func (b *Bundle) Apply(ctx context.Context, files network.Files) error {
	for _, back := range b.backends {
		if err := back.Apply(ctx, split(files, back.Name())); err != nil {
			return err
		}
	}
	return nil
}

func merge(dst network.Files, prefix string, src network.Files) {
	for name, content := range src {
		dst[prefix+"/"+name] = content
	}
}

func split(files network.Files, prefix string) network.Files {
	out := network.Files{}
	for name, content := range files {
		if after, ok := strings.CutPrefix(name, prefix+"/"); ok {
			out[after] = content
		}
	}
	return out
}
