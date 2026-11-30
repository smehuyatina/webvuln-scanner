package demo

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

func Web(hardened bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", page(hardened, `<h1>WebVuln Scanner Demo</h1>
<ul>
<li><a href="/guide">Hardened page</a></li>
<li><a href="/catalog?category=networks">Catalog</a></li>
<li><a href="/catalog?sort=title#results">Catalog by title</a></li>
</ul>
<form action="/catalog" method="get"><label>Search <input name="q"></label></form>
<form action="/contact" method="post"><label>Message <textarea name="message"></textarea></label></form>`))
	mux.HandleFunc("GET /catalog", page(hardened, `<h1>Catalog</h1><a href="/guide">Security guide</a>`))
	mux.HandleFunc("GET /guide", page(true, `<h1>Hardened page</h1><p>This page sets CSP, nosniff, and Referrer-Policy.</p>`))
	return mux
}

func page(hardened bool, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if hardened {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		fmt.Fprintf(w, `<!doctype html><html lang="en"><title>Scanner demo</title><body>%s</body></html>`, content)
	}
}

func ServeDNS(conn *net.UDPConn) error {
	buffer := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFromUDP(buffer)
		if err != nil {
			return err
		}
		response := dnsReply(buffer[:n])
		if len(response) != 0 {
			if _, err := conn.WriteToUDP(response, peer); err != nil {
				return err
			}
		}
	}
}

func dnsReply(packet []byte) []byte {
	var request dnsmessage.Message
	if err := request.Unpack(packet); err != nil || request.Response || request.OpCode != 0 || len(request.Questions) != 1 {
		return nil
	}
	question := request.Questions[0]
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true},
		Questions: request.Questions,
	}
	if question.Class != dnsmessage.ClassINET || !strings.EqualFold(question.Name.String(), "localhost.") {
		response.RCode = dnsmessage.RCodeNameError
	} else {
		answer := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 30}
		switch question.Type {
		case dnsmessage.TypeA:
			response.Answers = []dnsmessage.Resource{{Header: answer, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
		case dnsmessage.TypeAAAA:
			response.Answers = []dnsmessage.Resource{{Header: answer, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}}}
		}
	}
	result, _ := response.Pack()
	return result
}
