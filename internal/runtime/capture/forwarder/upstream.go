// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// liveRoutes sends the requests of an endpoint that declares routes to the one in force (ADR 0127). One per run's
// Manager, shared by its listeners. A run whose contract declares no route has none, and neither has an edition without
// route.go.
type liveRoutes interface {
	// begin ties the routes to the run before a listener serves; end stops what begin started, and is safe without it.
	begin(dir, run string, listeners ...*Listener)
	end()
	// choose is the route of l's next request, nil when l's endpoint declares none.
	choose(l *Listener) *routeChoice
	// moved reports whether c is no longer the route in force, and refuseMoved records the request not sent for it.
	moved(l *Listener, c *routeChoice) bool
	refuseMoved(l *Listener, r *http.Request, pid int, c *routeChoice, askID string)
	// refuseTunnel answers a tunnel or an upgrade that would go around the route in force; false when it did not.
	refuseTunnel(l *Listener, w http.ResponseWriter, r *http.Request, pid int) bool
}

// newLiveRoutes makes a run's live routes, nil when no entry of models declares one. route.go sets it from init.
var newLiveRoutes func(models []agent.ModelEndpoint, logger *slog.Logger, adjustable bool) liveRoutes

// errNoLiveRoutes is a contract with routes in an edition that cannot switch one. Validation refuses it first
// (agent.LiveModelRoutes); this keeps a table that did not come from there from running with its routes unread.
var errNoLiveRoutes = errors.New("forwarder: the contract declares model routes, and this edition of Tego cannot switch one")

func liveRoutesOf(models []agent.ModelEndpoint, opts Options) (liveRoutes, error) {
	if newLiveRoutes != nil {
		return newLiveRoutes(models, opts.Logger, opts.Adjustable), nil
	}
	for _, m := range models {
		if len(m.Routes) > 0 {
			return nil, errNoLiveRoutes
		}
	}
	return nil, nil
}

// routeChoice is the route one request takes, chosen once before its credential check: its name and backend as a line
// records them, its upstream URL, Host header and leg. Nil on a listener whose endpoint declares no route.
type routeChoice struct {
	name     string
	backend  string // host:port
	upstream *url.URL
	host     string
	leg      http.RoundTripper
}

// isDirect reports whether the choice is the endpoint's own backend.
func (c *routeChoice) isDirect() bool { return c.name == agent.DirectRoute }

// taken is the route as a line records it; nil for no choice.
func (c *routeChoice) taken() *record.RouteTaken {
	if c == nil {
		return nil
	}
	return &record.RouteTaken{Name: c.name, Authority: c.backend}
}

// routeName is the name of the route c chose: "" for no choice (an endpoint without routes), direct for the endpoint's
// own upstream.
func routeName(c *routeChoice) string {
	if c == nil {
		return ""
	}
	return c.name
}

// chooseRoute is the route of the request about to be decided; nil when the endpoint declares none.
func (l *Listener) chooseRoute() *routeChoice {
	if l.routes == nil {
		return nil
	}
	return l.routes.choose(l)
}

// routeMoved reports whether the endpoint's route is no longer the one c chose. forward asks it of a request that waited
// for an approval, which is then not sent, rather than sent where the person has just stopped sending the endpoint's
// requests.
func (l *Listener) routeMoved(c *routeChoice) bool { return c != nil && l.routes.moved(l, c) }

// makePlaintext makes t a tls: false leg, a route's or a models[] entry's own: no TLS, and a connection to this
// machine's loopback only.
func makePlaintext(t *http.Transport) {
	t.TLSClientConfig, t.ForceAttemptHTTP2 = nil, false
	t.DialContext = loopbackOnly(t.DialContext)
}

// errPlaintextOffLoopback is a tls: false leg whose host resolved to an address off this machine.
var errPlaintextOffLoopback = errors.New("forwarder: a plaintext model endpoint reached an address that is not this machine's loopback")

// loopbackOnly holds a plaintext leg to this machine by the address it connected to, not by its host's name (ADR
// 0127 §1): a resolver that sends localhost to DNS, or an answer that is not loopback, would otherwise have the prompts
// and an injected key cross the network in the clear. The check is on the connection's own remote address, so no
// lookup the dial made can differ from what is checked.
func loopbackOnly(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if ap, perr := netip.ParseAddrPort(c.RemoteAddr().String()); perr != nil || !ap.Addr().Unmap().IsLoopback() {
			_ = c.Close() // refused before a byte is written
			return nil, fmt.Errorf("%w: %s", errPlaintextOffLoopback, c.RemoteAddr())
		}
		return c, nil
	}
}
