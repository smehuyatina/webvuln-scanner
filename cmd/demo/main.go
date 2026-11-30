package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"webvuln-scanner/internal/demo"
)

func main() {
	httpPort := flag.Int("http-port", 8090, "Loopback HTTP demo port")
	dnsPort := flag.Int("dns-port", 53535, "Loopback UDP DNS demo port")
	hardened := flag.Bool("hardened", false, "Enable security headers on all demo pages")
	flag.Parse()
	if err := run(*httpPort, *dnsPort, *hardened); err != nil {
		log.Fatal(err)
	}
}

func run(httpPort, dnsPort int, hardened bool) error {
	web, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
	if err != nil {
		return err
	}
	defer web.Close()
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		return err
	}
	dns, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	defer dns.Close()
	fmt.Println("Demo HTTP URL http://" + web.Addr().String())
	fmt.Println("Demo UDP DNS resolver " + dns.LocalAddr().String())
	errs := make(chan error, 2)
	server := &http.Server{Handler: demo.Web(hardened), ReadHeaderTimeout: 3 * time.Second}
	go func() { errs <- demo.ServeDNS(dns) }()
	go func() { errs <- server.Serve(web) }()
	if err := <-errs; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
