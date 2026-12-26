// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/attention-span-ai/tego/internal/runtime/dnsbroker"
	"github.com/attention-span-ai/tego/pkg/policy/dnspolicy"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/net/dns/dnsmessage"
)

func init() { register(cmdDNS) }

func cmdDNS() Command {
	var f dnsFlags
	return Command{Name: "dns", Summary: "query the governed run's DNS broker", Usage: "<name> [--type A] [--run-dir path] [--server-pid pid] [--json]",
		Flags: f.register, Run: f.run}
}

// dnsFlags is what `tego dns`'s flags resolved to.
type dnsFlags struct {
	runDir, typ string
	serverPID   int
	asJSON      bool
}

func (f *dnsFlags) register(fs *flag.FlagSet) {
	pid, _ := strconv.Atoi(os.Getenv("TEGO_DNS_BROKER_PID"))
	fs.StringVar(&f.runDir, "run-dir", os.Getenv("TEGO_DNS_BROKER_DIR"), "private broker socket directory announced by the run (not its ledger directory)")
	fs.IntVar(&f.serverPID, "server-pid", pid, "expected broker launcher PID")
	fs.StringVar(&f.typ, "type", "A", "DNS question type")
	fs.BoolVar(&f.asJSON, "json", false, "one JSON response object")
}

func (f *dnsFlags) run(ctx context.Context, fs *flag.FlagSet, out, errs io.Writer) int {
	if fs.NArg() != 1 || f.runDir == "" || f.serverPID <= 0 {
		message(errs, "", 0, 0, "tego dns: one name and an authenticated run broker are required (--run-dir/--server-pid or governed broker environment)", codeUsage)
		return identity.ExitUsage
	}
	name, e := dnspolicy.CanonicalName(fs.Arg(0))
	typeID, valid := dnspolicy.Type(f.typ)
	if e != nil || !valid {
		message(errs, "", 0, 0, "tego dns: invalid name or question type", codeUsage)
		return identity.ExitUsage
	}
	if name != "." {
		name += "."
	}
	response, code := f.askBroker(ctx, name, dnsmessage.Type(typeID), errs)
	if response == nil {
		return code
	}
	if e = writeDNSAnswer(out, name, dnsmessage.Type(typeID), response, f.asJSON); e != nil {
		message(errs, "", 0, 0, "tego dns: output: "+e.Error(), codeIO)
		return identity.ExitError
	}
	if response.RCode != dnsmessage.RCodeSuccess {
		return identity.ExitFinding
	}
	return identity.ExitOK
}

// askBroker sends the question to the run's DNS broker and returns its answer. A nil answer is an error already said,
// with its exit code.
func (f *dnsFlags) askBroker(ctx context.Context, name string, typ dnsmessage.Type, errs io.Writer) (*dnsmessage.Message, int) {
	wireName, e := dnsmessage.NewName(name)
	if e != nil {
		message(errs, "", 0, 0, "tego dns: invalid DNS name", codeUsage)
		return nil, identity.ExitUsage
	}
	var id [2]byte
	if _, e = rand.Read(id[:]); e != nil {
		message(errs, "", 0, 0, "tego dns: "+e.Error(), codeIO)
		return nil, identity.ExitError
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: wireName, Type: typ, Class: dnsmessage.ClassINET}}}
	raw, e := q.Pack()
	if e == nil {
		raw, e = dnsbroker.Exchange(ctx, f.runDir, f.serverPID, raw)
	}
	if e != nil {
		message(errs, "", 0, 0, "tego dns: "+e.Error(), codeIO)
		return nil, identity.ExitError
	}
	var response dnsmessage.Message
	if e = response.Unpack(raw); e != nil {
		message(errs, "", 0, 0, "tego dns: invalid broker response", codeIO)
		return nil, identity.ExitError
	}
	return &response, identity.ExitOK
}

// writeDNSAnswer prints the broker's answer: one JSON object, or the question's line and one line per answer.
func writeDNSAnswer(out io.Writer, name string, typ dnsmessage.Type, response *dnsmessage.Message, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(struct {
			Name    string                `json:"name"`
			Type    string                `json:"type"`
			RCode   string                `json:"rcode"`
			Answers []dnsmessage.Resource `json:"answers"`
		}{name, typ.String(), response.RCode.String(), response.Answers})
	}
	if _, err := fmt.Fprintf(out, "%s %s %s\n", name, typ, response.RCode); err != nil {
		return err
	}
	for _, a := range response.Answers {
		body, err := json.Marshal(a.Body)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "%s %d %s %s\n", record.Printable(a.Header.Name.String()), a.Header.TTL, a.Header.Type, body); err != nil {
			return err
		}
	}
	return nil
}
